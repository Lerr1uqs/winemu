//! 将 Win32 命令创建投影成可由 Python 提供结果的 guest 停点。

use winemu_windows::{
    Builtin,
    processes::{STDERR, STDOUT},
};
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout,
    byteorder::little_endian::{U32, U64},
};

use crate::{
    Error, GuestEvent, GuestRuntime, Phase, Register,
    windows::{Effect, dword},
};

/// 提交给脚本的虚拟进程启动请求。
#[derive(Clone, Debug)]
pub struct CommandRequest {
    pub application: Option<String>,
    pub command_line: Option<String>,
    pub directory: Option<String>,
}

/// 脚本提交的虚拟进程退出结果。
#[derive(Clone, Copy)]
pub struct CommandOutput<'a> {
    pub exit_code: u32,
    pub stdout: &'a [u8],
    pub stderr: &'a [u8],
    pub error_code: Option<u32>,
}

#[derive(FromBytes, Immutable, KnownLayout)]
#[repr(C)]
struct StartupInfo {
    size: U32,
    reserved: [u8; 56],
    flags: U32,
    reserved2: [u8; 16],
    stdin: U64,
    stdout: U64,
    stderr: U64,
}

#[derive(FromBytes, Immutable, KnownLayout)]
#[repr(C)]
struct SecurityAttributes {
    size: U32,
    padding: [u8; 4],
    descriptor: U64,
    inherit: U32,
    padding2: [u8; 4],
}

pub(crate) struct PendingCommand {
    request: CommandRequest,
    information: Option<u64>,
    stdout: u64,
    stderr: u64,
}

impl GuestRuntime {
    /// 从 `CreateProcess` 参数读取请求，在调用方线程暂停等待脚本结果。
    pub(crate) fn start_command(&mut self, wide: bool) -> Result<Effect, Error> {
        let application = self.win_arg(0)?;
        let command_line = self.win_arg(1)?;
        let inherit = self.win_arg(4)? != 0;
        let creation_flags = dword(self.win_arg(5)?);
        let directory = self.win_arg(7)?;
        let startup = self.win_arg(8)?;
        let information = self.win_arg(9)?;
        if (application == 0 && command_line == 0) || startup == 0 || information == 0 {
            self.set_last_error(87)?;
            return Ok(Effect::Return(0));
        }
        if self.win_arg(2)? != 0
            || self.win_arg(3)? != 0
            || self.win_arg(6)? != 0
            || creation_flags & !(0x0800_0000 | 0x400) != 0
        {
            return Err(Error::Input("命令拦截仅支持普通同步创建及继承当前环境"));
        }
        let mut bytes = [0; size_of::<StartupInfo>()];
        self.read(startup, &mut bytes)?;
        let startup = StartupInfo::read_from_bytes(&bytes).expect("x64 STARTUPINFO 大小");
        if startup.size.get() as usize != size_of::<StartupInfo>() {
            self.set_last_error(87)?;
            return Ok(Effect::Return(0));
        }
        let (stdout, stderr) = if startup.flags.get() & 0x100 != 0 {
            if startup.stdin.get() != 0
                || !inherit
                || !self.processes.inherits_writer(startup.stdout.get())
                || !self.processes.inherits_writer(startup.stderr.get())
            {
                self.set_last_error(6)?;
                return Ok(Effect::Return(0));
            }
            (startup.stdout.get(), startup.stderr.get())
        } else {
            (STDOUT, STDERR)
        };
        let text = |address| {
            (address != 0)
                .then(|| self.string(address, wide))
                .transpose()
        };
        let request = CommandRequest {
            application: text(application)?,
            command_line: text(command_line)?,
            directory: text(directory)?,
        };
        self.pending_command = Some(PendingCommand {
            request,
            information: Some(information),
            stdout,
            stderr,
        });
        Ok(Effect::Command)
    }

    /// 将 `WinExec` 的 ANSI 命令行也提交给同一个脚本拦截器。
    pub(crate) fn start_legacy_command(&mut self) -> Result<Effect, Error> {
        let pointer = self.win_arg(0)?;
        if pointer == 0 {
            self.set_last_error(87)?;
            return Ok(Effect::Return(0));
        }
        self.pending_command = Some(PendingCommand {
            request: CommandRequest {
                application: None,
                command_line: Some(self.string(pointer, false)?),
                directory: None,
            },
            information: None,
            stdout: STDOUT,
            stderr: STDERR,
        });
        Ok(Effect::Command)
    }

    /// 读取当前 API 停点中的虚拟命令请求。
    pub fn command(&self) -> Result<&CommandRequest, Error> {
        self.pending_command
            .as_ref()
            .map(|pending| &pending.request)
            .ok_or(Error::Input("当前没有待处理的 guest 命令"))
    }

    /// 将脚本结果发布为已完成进程并沿 Win64 ABI 返回调用者。
    pub fn complete_command(&mut self, output: CommandOutput<'_>) -> Result<(), Error> {
        if self.phase != Phase::Command {
            return Err(Error::Input("当前没有待处理的 guest 命令"));
        }
        let pending = self
            .pending_command
            .take()
            .ok_or(Error::Input("缺少待处理的命令"))?;
        let value = if let Some(code) = output.error_code {
            self.set_last_error(code)?;
            if pending.information.is_none() && code < 32 {
                u64::from(code)
            } else {
                0
            }
        } else {
            for (handle, bytes) in [
                (pending.stdout, output.stdout),
                (pending.stderr, output.stderr),
            ] {
                if bytes.len() > 1024 * 1024 {
                    return Err(Error::Input("单个命令输出流最多 1 MiB"));
                }
                if matches!(handle, STDOUT | STDERR) {
                    if !bytes.is_empty() {
                        self.record(GuestEvent::Output {
                            stream: if handle == STDOUT { 1 } else { 2 },
                            data: bytes.to_vec(),
                        });
                    }
                } else {
                    self.processes
                        .pipe_write(handle, bytes)
                        .ok_or(Error::Input("无效的命令输出句柄"))?
                        .map_err(|_| Error::Input("命令输出管道没有读端"))?;
                }
            }
            if let Some(address) = pending.information {
                let information = self.processes.completed(output.exit_code);
                self.write(address, information.as_bytes())?;
                1
            } else {
                33
            }
        };
        self.return_from_api(self.cpu.reg(Register::RIP)?, value)?;
        self.phase = Phase::Running;
        Ok(())
    }

    /// `CreatePipe` 和 `SetHandleInformation` 负责准备可继承的重定向句柄。
    pub(crate) fn command_pipe(&mut self, api: Builtin) -> Result<u64, Error> {
        let arg0 = self.win_arg(0)?;
        let arg1 = self.win_arg(1)?;
        let arg2 = self.win_arg(2)?;
        match api {
            Builtin::PipeCreate => {
                if arg0 == 0 || arg1 == 0 {
                    self.set_last_error(87)?;
                    return Ok(0);
                }
                let inherit = if arg2 == 0 {
                    false
                } else {
                    let mut bytes = [0; size_of::<SecurityAttributes>()];
                    self.read(arg2, &mut bytes)?;
                    let attributes = SecurityAttributes::read_from_bytes(&bytes)
                        .expect("x64 SECURITY_ATTRIBUTES 大小");
                    if attributes.size.get() as usize != size_of::<SecurityAttributes>()
                        || attributes.descriptor.get() != 0
                    {
                        self.set_last_error(87)?;
                        return Ok(0);
                    }
                    attributes.inherit.get() != 0
                };
                let (read, write) = self.processes.pipe(inherit);
                self.write(arg0, &read.to_le_bytes())?;
                self.write(arg1, &write.to_le_bytes())?;
                Ok(1)
            }
            Builtin::HandleInformation => {
                if arg1 != 1 || arg2 > 1 {
                    self.set_last_error(87)?;
                    return Ok(0);
                }
                if !self.processes.set_inheritable(arg0, arg2 != 0) {
                    self.set_last_error(6)?;
                    return Ok(0);
                }
                Ok(1)
            }
            _ => unreachable!("命令管道 API"),
        }
    }
}
