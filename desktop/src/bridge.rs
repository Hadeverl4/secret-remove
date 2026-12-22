//! Cầu nối giữa giao diện và bộ mã Node trong ../ai. Chỉ có bốn loại yêu cầu cố định.

use std::{
    fs,
    io::Write,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
};

const CREATE_NEW_CONSOLE: u32 = 0x10;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const HOSTS: &str = "ai/allowed-hosts.txt";
const FILES: &[(&str, &[u8])] = &[
    ("engine.js", include_bytes!("../../engine.js")),
    ("ai/ai.js", include_bytes!("../../ai/ai.js")),
    ("ai/api.js", include_bytes!("../../ai/api.js")),
    ("ai/workspace.js", include_bytes!("../../ai/workspace.js")),
    ("ai/mcp.js", include_bytes!("../../ai/mcp.js")),
    ("ai/proxy.js", include_bytes!("../../ai/proxy.js")),
    ("ai/GUIDE.md", include_bytes!("../../ai/GUIDE.md")),
    ("ai/Dockerfile", include_bytes!("../../ai/Dockerfile")),
    ("ai/.dockerignore", include_bytes!("../../ai/.dockerignore")),
    (HOSTS, include_bytes!("../../ai/allowed-hosts.txt")),
];
static UNPACKED: Mutex<bool> = Mutex::new(false);

/// Bung bộ mã AI ra ~/.secret-remove/app; giữ allowed-hosts.txt người dùng đã sửa.
fn app_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("SECRET_REMOVE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|p| Path::new(&p).join(".secret-remove")))
        .ok_or("không tìm thấy thư mục người dùng")?;
    let dir = home.join("app");
    let mut done = UNPACKED.lock().map_err(|_| "lỗi nội bộ")?;
    if !*done {
        fs::create_dir_all(dir.join("ai")).map_err(|e| e.to_string())?;
        for (name, data) in FILES {
            let file = dir.join(name);
            if *name == HOSTS && file.exists() || fs::read(&file).is_ok_and(|old| old == *data) {
                continue;
            }
            fs::write(&file, data).map_err(|e| format!("không ghi được {}: {e}", file.display()))?;
        }
        *done = true;
    }
    Ok(dir)
}

fn node_error(e: std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        "chưa cài Node.js 20 trở lên (nodejs.org), cài xong hãy mở lại app".into()
    } else {
        e.to_string()
    }
}

fn api(body: &str) -> Result<String, String> {
    let mut child = Command::new("node")
        .arg(app_dir()?.join("ai").join("api.js"))
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(node_error)?;
    let mut stdin = child.stdin.take().ok_or("lỗi nội bộ")?;
    stdin.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
    drop(stdin);
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    String::from_utf8(out.stdout).ok().filter(|s| s.starts_with('{')).ok_or("bộ xử lý AI bị lỗi".into())
}

fn terminal(ws: &str, tool: &str) -> Result<String, String> {
    let args: &[&str] = match tool {
        "claude" => &["claude"],
        "codex" => &["codex"],
        "codex-login" => &["codex", "login", "--device-auth"],
        "editor" => &["editor"],
        _ => return Err("yêu cầu không hợp lệ".into()),
    };
    if !Path::new(ws).is_absolute() || !Path::new(ws).is_dir() {
        return Err("không tìm thấy vùng sạch".into());
    }
    Command::new("node")
        .arg(app_dir()?.join("ai").join("ai.js"))
        .args(["run", ws])
        .args(args)
        .env("SECRET_REMOVE_PAUSE", "1")
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()
        .map_err(node_error)?;
    Ok(r#"{"ok":true}"#.into())
}

fn dispatch(verb: &str, args: &[&str]) -> Result<String, String> {
    match (verb, args) {
        ("api", [body]) => api(body),
        ("terminal", [ws, tool]) => terminal(ws, tool),
        ("explore", [ws]) => {
            let ws = Path::new(ws);
            if !ws.is_absolute() || !ws.is_dir() {
                return Err("không tìm thấy vùng sạch".into());
            }
            Command::new("explorer.exe").arg(ws).spawn().map_err(|e| e.to_string())?;
            Ok(r#"{"ok":true}"#.into())
        }
        ("pick", []) => {
            let picked = rfd::FileDialog::new().set_title("Chọn source gốc").pick_folder();
            let path = picked.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            Ok(format!(r#"{{"ok":true,"path":{}}}"#, quote(&path)))
        }
        _ => Err("yêu cầu không hợp lệ".into()),
    }
}

/// Chuỗi JSON/JavaScript an toàn: mọi ký tự ngoài chữ số ASCII đều thành \uXXXX.
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for unit in s.encode_utf16() {
        match u8::try_from(unit) {
            Ok(b) if b.is_ascii_alphanumeric() || b == b' ' => out.push(b as char),
            _ => out.push_str(&format!("\\u{unit:04x}")),
        }
    }
    out.push('"');
    out
}

/// Tin nhắn: id, loại, tham số..., ngăn bởi U+001F. Trả về đoạn script báo kết quả.
pub fn handle(message: &str) -> String {
    let parts: Vec<&str> = message.split('\u{1f}').collect();
    let (id, result) = match parts.as_slice() {
        [id, verb, args @ ..] => (*id, dispatch(verb, args)),
        _ => ("", Err("yêu cầu không hợp lệ".to_string())),
    };
    let text = result.unwrap_or_else(|e| format!(r#"{{"ok":false,"error":{}}}"#, quote(&e)));
    format!("window.__srReply({},{})", quote(id), quote(&text))
}
