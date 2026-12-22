#![windows_subsystem = "windows"]
//! Vỏ cửa sổ cho ../index.html. Mọi file giao diện được nhúng thẳng vào exe.

use std::borrow::Cow;
mod bridge;
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    platform::windows::IconExtWindows,
    window::{Icon, WindowBuilder},
};
use wry::{http::Response, NewWindowResponse, WebContext, WebViewBuilder, WebViewBuilderExtWindows};

const HOME: &str = "http://app.localhost/";
// Hai cờ đầu giữ như mặc định của wry; host-resolver-rules làm mọi tên miền không phân giải được.
const BROWSER_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
    --disable-background-networking --host-resolver-rules=\"MAP * ~NOTFOUND\"";

fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    Some(match path {
        "/" | "/index.html" => ("text/html; charset=utf-8", include_bytes!("../../index.html")),
        "/engine.js" => ("text/javascript; charset=utf-8", include_bytes!("../../engine.js")),
        "/app.js" => ("text/javascript; charset=utf-8", include_bytes!("../../app.js")),
        "/ai-tab.js" => ("text/javascript; charset=utf-8", include_bytes!("../../ai-tab.js")),
        _ => return None,
    })
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let event_loop = EventLoopBuilder::<String>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let window = WindowBuilder::new()
        .with_title("Secret Remove")
        .with_inner_size(LogicalSize::new(1180.0, 820.0))
        .with_min_inner_size(LogicalSize::new(480.0, 400.0))
        .with_window_icon(Icon::from_resource(1, None).ok())
        .build(&event_loop)?;

    // Dữ liệu tạm của WebView2; chế độ ẩn danh nên không lưu nội dung bạn dán
    let mut context = WebContext::new(Some(std::env::temp_dir().join("SecretRemove-WebView2")));
    let webview = WebViewBuilder::new_with_web_context(&mut context)
        .with_incognito(true)
        .with_clipboard(true)
        .with_devtools(false)
        .with_additional_browser_args(BROWSER_ARGS)
        .with_custom_protocol("app".into(), |_, request| {
            let (status, mime, body) = match asset(request.uri().path()) {
                Some((mime, body)) => (200, mime, body),
                None => (404, "text/plain", &b""[..]),
            };
            Response::builder()
                .status(status)
                .header("Content-Type", mime)
                .body(Cow::Borrowed(body))
                .unwrap()
        })
        // Chỉ trang của chính app mới gửi được yêu cầu; việc chậm chạy ở luồng khác
        .with_ipc_handler(move |request| {
            if request.uri().host() != Some("app.localhost") {
                return;
            }
            let (message, proxy) = (request.into_body(), proxy.clone());
            std::thread::spawn(move || {
                let _ = proxy.send_event(bridge::handle(&message));
            });
        })
        .with_navigation_handler(|url| url.starts_with(HOME) || url.starts_with("app://localhost"))
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_url("app://localhost/")
        .build(&window)?;

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(script) => {
                let _ = webview.evaluate_script(&script);
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => *flow = ControlFlow::Exit,
            _ => {}
        }
    })
}

#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, kind: u32) -> i32;
}

fn main() {
    if let Err(e) = run() {
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let text = wide(&format!("Không mở được cửa sổ. Máy cần có Microsoft Edge WebView2 Runtime.\n\n{e}"));
        let title = wide("Secret Remove");
        unsafe { MessageBoxW(0, text.as_ptr(), title.as_ptr(), 0x10) };
    }
}
