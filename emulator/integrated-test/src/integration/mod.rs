//! [TEST] 通过真实 Windows x64 PE 验证完整 guest 运行路径。

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

use winemu_guest_runtime::{
    DEFAULT_BUDGET, Event, GuestEvent, GuestRuntime, RegistryValue, Symbol,
};

/// [TEST] 使用仓库脚本构建真实、可重定位的 PE 验收工件。
fn fixtures() -> &'static Path {
    static FIXTURES: OnceLock<PathBuf> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let output = root.join("target/acceptance-fixtures");
        let status = Command::new("uv")
            .current_dir(&root)
            .args([
                "run",
                "--no-project",
                "python",
                "scripts/build_fixtures.py",
                "--output",
            ])
            .arg(&output)
            .status()
            .expect("可通过 uv 执行 Windows fixture 构建");
        assert!(status.success(), "Windows x64 PE fixture 构建失败");
        output
    })
}

/// [TEST] 依赖、重定位、DllMain、工作线程和脚本 API 在一次 EXE 中协作。
#[test]
fn runs_dependency_graph_and_multithreaded_exe() {
    let mut runtime = GuestRuntime::new().unwrap();
    runtime.set_environment("MODE", Some("test")).unwrap();
    runtime.set_command_line("winemu fixture").unwrap();
    runtime.set_directory("C:/assets").unwrap();
    runtime.mount_file("c:/assets/data.bin", b"abcde").unwrap();
    runtime
        .seed_registry(
            0x8000_0001,
            "Software\\WinEmu",
            "Score",
            RegistryValue {
                kind: 4,
                data: 23_u32.to_le_bytes().to_vec(),
            },
        )
        .unwrap();
    runtime
        .register_api("script-shim.dll", Symbol::Name("Score".into()), 1)
        .unwrap();
    let exe = runtime.load_path(&fixtures().join("main.exe")).unwrap();
    let modules = runtime.modules();
    let leaf = modules.iter().find(|m| m.name == "leaf.dll").unwrap();
    let bridge = modules.iter().find(|m| m.name == "bridge.dll").unwrap();
    assert_ne!(leaf.base, bridge.base);
    assert_ne!(leaf.base, 0x1_8000_0000);
    assert_eq!(
        runtime
            .resolve("bridge.dll", &Symbol::Name("Forwarded".into()))
            .unwrap(),
        runtime.resolve("leaf.dll", &Symbol::Ordinal(7)).unwrap()
    );

    runtime.start_exe(exe.base, DEFAULT_BUDGET).unwrap();
    let mut hook_threads = Vec::new();
    loop {
        match runtime.advance().unwrap() {
            Event::Api(1) => {
                let parameters = (0..6)
                    .map(|i| runtime.argument(i).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(parameters, [1, 2, 3, 4, 5, 6]);
                hook_threads.push(runtime.thread());
                runtime
                    .complete_callback(Some(parameters.iter().sum()))
                    .unwrap();
            }
            Event::Exited(code) => {
                assert_eq!(code, 42);
                break;
            }
            event => panic!("unexpected guest stop: {event:?}"),
        }
    }
    hook_threads.sort_unstable();
    assert_eq!(hook_threads, [4244, 4245]);
    let (events, dropped) = runtime.take_events();
    assert_eq!(dropped, 0);
    let attached = events
        .iter()
        .filter_map(|record| match &record.event {
            GuestEvent::DllAttached(name) => Some(name.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        attached,
        ["leaf.dll", "bridge.dll", "tls_fixture.dll", "dynamic.dll"]
    );
    assert!(events.iter().any(|record| matches!(
        record.event,
        GuestEvent::ThreadSwitched {
            from: 4244,
            to: 4245
        }
    )));
}

/// [TEST] 可选用宿主提供的 Windows x64 System32 执行真实的 ntdll 导出。
#[test]
fn executes_user_supplied_windows_system_dll() {
    let Some(directory) = std::env::var_os("WINEMU_SYSTEM32") else {
        eprintln!("WINEMU_SYSTEM32 未设置，跳过专有 Windows 系统 DLL 验收");
        return;
    };
    let mut runtime = GuestRuntime::new().unwrap();
    runtime.add_dll_directory(Path::new(&directory)).unwrap();
    let exe = runtime
        .load_path(&fixtures().join("native_system.exe"))
        .unwrap();
    assert!(
        runtime
            .modules()
            .iter()
            .any(|module| module.name == "ntdll.dll")
    );
    runtime.start_exe(exe.base, DEFAULT_BUDGET).unwrap();
    assert_eq!(runtime.advance().unwrap(), Event::Returned(6));
}
