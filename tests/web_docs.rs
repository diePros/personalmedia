mod common;

use axum::body::Body;
use axum::http::{Method, header};
use common::*;
use personal_media::user_db::{Channel, Level, document_overrides};
use personal_media::web::docs::content_disposition;

const PDF: &[u8] = include_bytes!("fixtures/text.pdf");

async fn upload(
    t: &TestApp,
    c: &Client,
    name: &str,
    mime: &str,
    bytes: &[u8],
    fields: &[(&str, &str)],
) -> serde_json::Value {
    let resp = t
        .post_multipart("/api/upload", fields, &[("file", name, mime, bytes)], c)
        .await;
    assert_eq!(resp.status(), 200, "upload {name}");
    serde_json::from_slice(&body_bytes(resp).await).unwrap()
}

async fn upload_id(t: &TestApp, c: &Client, name: &str, mime: &str, bytes: &[u8]) -> String {
    let v = upload(t, c, name, mime, bytes, &[]).await;
    assert_eq!(v["status"], "stored");
    v["id"].as_str().unwrap().to_owned()
}

fn set_access(t: &TestApp, c: &Client, id: &str, level: Option<Level>) {
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| {
        personal_media::user_db::set_document_access(conn, id, Channel::Web, level).unwrap()
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn upload_list_detail_download_roundtrip() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let v = upload(
        &t,
        &c,
        "Rechnung.pdf",
        "application/pdf",
        PDF,
        &[
            ("title", "Meine Rechnung"),
            ("tags", " a , b,,"),
            ("date", "2024-03-01"),
        ],
    )
    .await;
    let id = v["id"].as_str().unwrap().to_owned();

    let list = body_string(t.get("/documents", &c).await).await;
    assert!(list.contains("Meine Rechnung"));
    assert!(list.contains(&format!("/documents/{id}")));

    let detail = t.get(&format!("/documents/{id}"), &c).await;
    assert_eq!(detail.status(), 200);
    let html = body_string(detail).await;
    assert!(html.contains(&format!(
        "<iframe class=\"preview\" src=\"/documents/{id}/raw\""
    )));
    assert!(html.contains("2024-03-01"));

    let raw = t.get(&format!("/documents/{id}/raw"), &c).await;
    assert_eq!(raw.status(), 200);
    assert_eq!(header_str(&raw, "content-type"), "application/pdf");
    assert!(header_str(&raw, "content-disposition").starts_with("inline;"));
    assert_eq!(header_str(&raw, "x-frame-options"), "SAMEORIGIN");
    assert_eq!(
        header_str(&raw, "content-security-policy"),
        "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; object-src 'self'; frame-ancestors 'self'"
    );
    assert_eq!(header_str(&raw, "content-length"), PDF.len().to_string());
    assert_eq!(body_bytes(raw).await, PDF);

    let dl = t.get(&format!("/documents/{id}/download"), &c).await;
    assert_eq!(dl.status(), 200);
    assert_eq!(header_str(&dl, "content-type"), "application/octet-stream");
    assert!(
        header_str(&dl, "content-disposition").starts_with("attachment; filename=\"Rechnung.pdf\"")
    );
    assert_eq!(body_bytes(dl).await, PDF);
}

#[tokio::test(flavor = "multi_thread")]
async fn search_partial_for_htmx() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload(
        &t,
        &c,
        "n.txt",
        "text/plain",
        b"Vertrag mit Inhalt",
        &[("title", "Notiz")],
    )
    .await;
    wait_extracted(&t, &c, "vertrag").await;
    let resp = t.hx_get("/search?q=vertrag", &c).await;
    assert_eq!(resp.status(), 200);
    let html = body_string(resp).await;
    assert!(!html.contains("<html"));
    assert!(html.contains("Notiz"));
    let full = body_string(t.get("/search?q=vertrag", &c).await).await;
    assert!(full.contains("<html"));
    assert!(full.contains("hx-push-url=\"false\""));
}

async fn wait_extracted(t: &TestApp, c: &Client, q: &str) {
    wait_extracted_n(t, c, q, 1).await;
}

/// Waits until a words search for `q` finds at least `n` documents.
async fn wait_extracted_n(t: &TestApp, c: &Client, q: &str, n: usize) {
    for _ in 0..100 {
        let html = body_string(t.hx_get(&format!("/search?q={q}"), c).await).await;
        if html.matches("class=\"doc-item\"").count() >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("text not indexed");
}

#[tokio::test(flavor = "multi_thread")]
async fn snippet_is_escaped() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload(
        &t,
        &c,
        "x.txt",
        "text/plain",
        b"<script>alert(1)</script> Vertrag",
        &[("title", "Plain")],
    )
    .await;
    wait_extracted(&t, &c, "vertrag").await;
    let html = body_string(t.hx_get("/search?q=vertrag", &c).await).await;
    assert!(html.contains("&lt;script&gt;"), "{html}");
    assert!(html.contains("<mark>Vertrag</mark>"), "{html}");
    assert!(!html.contains("<script>"));
}

#[tokio::test(flavor = "multi_thread")]
async fn html_and_svg_uploads_are_never_inline() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    for (name, mime) in [("x.html", "text/html"), ("x.svg", "image/svg+xml")] {
        let body = format!("<svg onload=alert(1)> {name}");
        let id = upload_id(&t, &c, name, mime, body.as_bytes()).await;
        let raw = t.get(&format!("/documents/{id}/raw"), &c).await;
        assert_eq!(raw.status(), 303);
        assert_eq!(
            header_str(&raw, "location"),
            format!("/documents/{id}/download")
        );
        let dl = t.get(&format!("/documents/{id}/download"), &c).await;
        assert_eq!(header_str(&dl, "content-type"), "application/octet-stream");
        assert!(header_str(&dl, "content-disposition").starts_with("attachment"));
        let detail = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
        assert!(!detail.contains("class=\"preview\""));
    }
}

#[test]
fn content_disposition_handles_hostile_names() {
    let long = "x".repeat(300);
    let long_ext = format!("{}.pdf", "y".repeat(300));
    for name in [
        "a\"b\r\nc.pdf",
        "Prüfung.pdf",
        "../../etc/passwd",
        &long,
        &long_ext,
        "a\\b.txt",
    ] {
        let v = content_disposition("attachment", name);
        let s = v.to_str().expect("header is visible ASCII");
        assert!(!s.contains('\r') && !s.contains('\n'));
        let rest = s.strip_prefix("attachment; filename=\"").unwrap();
        let (fallback, tail) = rest.split_once('"').unwrap();
        assert!(!fallback.contains('\\') && !fallback.contains('/'));
        assert!(fallback.is_ascii() && fallback.len() <= 150, "{fallback}");
        assert!(tail.starts_with("; filename*=UTF-8''"));
    }
    let s = content_disposition("attachment", &long_ext);
    assert!(s.to_str().unwrap().contains(".pdf\";"));
    let s = content_disposition("attachment", "Prüfung.pdf");
    let s = s.to_str().unwrap();
    assert!(s.contains("filename=\"Pr_fung.pdf\""));
    assert!(s.contains("Pr%C3%BCfung.pdf"));
}

#[tokio::test(flavor = "multi_thread")]
async fn upload_too_large_413() {
    let t = TestApp::with_config(|cfg| cfg.max_upload_bytes = 1024);
    let c = t.session_for("alice");
    let resp = t
        .post_multipart(
            "/api/upload",
            &[],
            &[(
                "file",
                "big.bin",
                "application/octet-stream",
                &vec![7u8; 2048],
            )],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 413);
    let resp = t
        .post_multipart(
            "/api/upload",
            &[("date", "2024-13-45")],
            &[("file", "a.bin", "application/octet-stream", b"hi")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 422);
    let resp = t
        .post_multipart("/api/upload", &[("title", "x")], &[], &c)
        .await;
    assert_eq!(resp.status(), 400);
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_text_field_before_the_file_is_413() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let big = "x".repeat(8 * 1024 + 1);
    let resp = t
        .post_multipart(
            "/api/upload",
            &[("title", &big)],
            &[("file", "a.bin", "application/octet-stream", b"hi")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 413);
    // 8 KiB passes the field cap but is over the 300-character title cap.
    let at_cap = "x".repeat(8 * 1024);
    let resp = t
        .post_multipart(
            "/api/upload",
            &[("title", &at_cap)],
            &[("file", "a.bin", "application/octet-stream", b"hi")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 422);
    let ok = "x".repeat(300);
    let resp = t
        .post_multipart(
            "/api/upload",
            &[("title", &ok)],
            &[("file", "a.bin", "application/octet-stream", b"hi")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn client_aborted_upload_is_400_not_500() {
    use axum::body::Body;
    use axum::http::{Method, header};
    let t = TestApp::new();
    let c = t.session_for("alice");
    // The body ends in the middle of the file part: no closing boundary.
    let body =
        "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pdf\"\r\n\r\nPARTIAL";
    let req = builder(Method::POST, "/api/upload", &c)
        .header("sec-fetch-site", "same-origin")
        .header("x-csrf-token", &c.csrf)
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=b")
        .body(Body::from(body))
        .unwrap();
    let resp = t.request(req).await;
    assert_eq!(resp.status(), 400);
    assert!(body_string(resp).await.contains("upload aborted"));
    let list = body_string(t.get("/documents", &c).await).await;
    assert!(list.contains("No documents yet."), "nothing was stored");
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_upload_returns_duplicate_json() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"same").await;
    let v = upload(&t, &c, "b.bin", "application/octet-stream", b"same", &[]).await;
    assert_eq!(v["status"], "duplicate");
    assert_eq!(v["existing_id"], id);
    assert_eq!(v["existing_title"], "a");
    let v = upload(
        &t,
        &c,
        "b.bin",
        "application/octet-stream",
        b"same",
        &[("on_duplicate", "keep")],
    )
    .await;
    assert_eq!(v["status"], "stored");
    let kept = v["id"].as_str().unwrap().to_owned();
    // A hidden duplicate is stored as a new copy and not revealed.
    set_access(&t, &c, &id, Some(Level::Off));
    set_access(&t, &c, &kept, Some(Level::Off));
    let v = upload(&t, &c, "c.bin", "application/octet-stream", b"same", &[]).await;
    assert_eq!(v["status"], "stored");
}

#[tokio::test(flavor = "multi_thread")]
async fn upload_needs_csrf_header_and_session() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let mut no_csrf = c.clone();
    no_csrf.csrf.clear();
    let resp = t
        .post_multipart(
            "/api/upload",
            &[],
            &[("file", "a", "text/plain", b"x")],
            &no_csrf,
        )
        .await;
    assert_eq!(resp.status(), 403);
    let resp = t
        .post_multipart(
            "/api/upload",
            &[],
            &[("file", "a", "text/plain", b"x")],
            &Client::anon(),
        )
        .await;
    assert_ne!(resp.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn edit_tags_and_title() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"data").await;
    let resp = t
        .post_form(
            &format!("/documents/{id}"),
            &[
                ("title", "Neu"),
                ("date", "2023-05-06"),
                ("tags", " x, y ,,z "),
            ],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    let html = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
    assert!(html.contains("<h1>Neu</h1>"));
    assert!(html.contains("2023-05-06"));
    assert!(html.contains("value=\"x, y, z\""));
    let resp = t
        .post_form(
            &format!("/documents/{id}"),
            &[("title", "Neu"), ("date", "bad"), ("tags", "")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 422);
    let resp = t
        .post_form(
            &format!("/documents/{id}"),
            &[("title", "Neu"), ("date", ""), ("tags", "")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    let html = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
    assert!(!html.contains("2023-05-06"));
}

#[tokio::test(flavor = "multi_thread")]
async fn retry_only_when_failed() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"data").await;
    let html = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
    assert!(!html.contains("/retry"));
    let resp = t
        .post_form(&format!("/documents/{id}/retry"), &[], &c)
        .await;
    assert_eq!(resp.status(), 409);
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| {
        personal_media::user_db::set_text(
            conn,
            &id,
            personal_media::user_db::TextStatus::Failed,
            None,
            None,
            1,
        )
        .unwrap()
    });
    let html = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
    assert!(html.contains("/retry"));
    assert!(html.contains("Text extraction failed"));
    let resp = t
        .post_form(&format!("/documents/{id}/retry"), &[], &c)
        .await;
    assert_eq!(resp.status(), 303);
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_requires_confirm() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"data").await;
    let resp = t
        .post_form(&format!("/documents/{id}/delete"), &[], &c)
        .await;
    assert_eq!(resp.status(), 400);
    assert_eq!(t.get(&format!("/documents/{id}"), &c).await.status(), 200);
    let resp = t
        .post_form(&format!("/documents/{id}/delete"), &[("confirm", "on")], &c)
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(t.get(&format!("/documents/{id}"), &c).await.status(), 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn other_users_document_is_404() {
    let t = TestApp::new();
    let a = t.session_for("alice");
    let b = t.session_for("bob");
    let id = upload_id(&t, &a, "a.bin", "application/octet-stream", b"secret").await;
    for path in ["", "/raw", "/download"] {
        assert_eq!(
            t.get(&format!("/documents/{id}{path}"), &b).await.status(),
            404
        );
    }
    assert_eq!(
        t.post_form(&format!("/documents/{id}/delete"), &[("confirm", "on")], &b)
            .await
            .status(),
        404
    );
    assert_eq!(
        t.post_form(
            &format!("/documents/{id}/access"),
            &[("web", "full"), ("mcp", "full"), ("semantic_index", "full")],
            &b
        )
        .await
        .status(),
        404
    );
    assert_eq!(t.get(&format!("/documents/{id}"), &a).await.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn web_off_document_hidden_from_list_search_and_detail() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload(
        &t,
        &c,
        "geheim.txt",
        "text/plain",
        b"Vertrag",
        &[("title", "Geheimtitel")],
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    wait_extracted(&t, &c, "vertrag").await;
    set_access(&t, &c, &id, Some(Level::Off));
    assert!(
        !body_string(t.get("/documents", &c).await)
            .await
            .contains("Geheimtitel")
    );
    assert!(
        !body_string(t.get("/search?q=vertrag", &c).await)
            .await
            .contains("Geheimtitel")
    );
    for path in ["", "/raw", "/download"] {
        assert_eq!(
            t.get(&format!("/documents/{id}{path}"), &c).await.status(),
            404
        );
    }
    for (path, fields) in [
        ("", vec![("title", "x"), ("date", ""), ("tags", "")]),
        ("/delete", vec![("confirm", "on")]),
        ("/retry", vec![]),
    ] {
        assert_eq!(
            t.post_form(&format!("/documents/{id}{path}"), &fields, &c)
                .await
                .status(),
            404
        );
    }
    // The owner can still un-hide it.
    let resp = t
        .post_form(
            &format!("/documents/{id}/access"),
            &[
                ("web", "default"),
                ("mcp", "default"),
                ("semantic_index", "default"),
            ],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert!(
        body_string(t.get("/documents", &c).await)
            .await
            .contains("Geheimtitel")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_level_detail_has_no_preview_or_download() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.pdf", "application/pdf", PDF).await;
    set_access(&t, &c, &id, Some(Level::Metadata));
    let resp = t.get(&format!("/documents/{id}"), &c).await;
    assert_eq!(resp.status(), 200);
    let html = body_string(resp).await;
    assert!(html.contains("<h1>a</h1>"));
    assert!(!html.contains("<iframe") && !html.contains("<img"));
    assert!(!html.contains("/download") && !html.contains("/raw"));
    assert!(html.contains(&format!("action=\"/documents/{id}/delete\"")));
    assert!(html.contains(&format!("/documents/{id}/access")));
    assert_eq!(
        t.get(&format!("/documents/{id}/raw"), &c).await.status(),
        404
    );
    assert_eq!(
        t.get(&format!("/documents/{id}/download"), &c)
            .await
            .status(),
        404
    );
    assert!(
        body_string(t.get("/documents", &c).await)
            .await
            .contains("/documents/")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn access_override_form_roundtrip() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"data").await;
    let post = |web: &'static str, mcp: &'static str, sem: &'static str| {
        let (t, c, id) = (&t, &c, id.clone());
        async move {
            t.post_form(
                &format!("/documents/{id}/access"),
                &[("web", web), ("mcp", mcp), ("semantic_index", sem)],
                c,
            )
            .await
        }
    };
    let overrides = || {
        let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
        u.with_db(|conn| document_overrides(conn, &id).unwrap())
    };
    assert_eq!(post("full", "off", "metadata").await.status(), 303);
    let o = overrides();
    assert_eq!(o.get(&Channel::Web), Some(&Level::Full));
    assert_eq!(o.get(&Channel::Mcp), Some(&Level::Off));
    assert_eq!(o.get(&Channel::SemanticIndex), Some(&Level::Metadata));
    let html = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
    assert!(html.contains("<option value=\"off\" selected>"));
    assert_eq!(post("default", "default", "metadata").await.status(), 303);
    let o = overrides();
    assert_eq!(o.len(), 1);
    assert_eq!(o.get(&Channel::SemanticIndex), Some(&Level::Metadata));
    assert_eq!(post("bogus", "default", "default").await.status(), 422);
    // Setting web to off sends the owner back to the list.
    let resp = post("off", "default", "default").await;
    assert_eq!(resp.status(), 303);
    assert_eq!(header_str(&resp, "location"), "/documents");
}

#[tokio::test(flavor = "multi_thread")]
async fn pagination_links() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    for i in 0..51 {
        upload_id(
            &t,
            &c,
            "f.bin",
            "application/octet-stream",
            format!("doc {i}").as_bytes(),
        )
        .await;
    }
    let html = body_string(t.get("/documents", &c).await).await;
    assert!(html.contains("rel=\"next\""));
    assert!(!html.contains("rel=\"prev\""));
    // Live pager: htmx swap without touching the address bar, plain href as fallback.
    assert!(html.contains(
        "href=\"/documents?page=2\" rel=\"next\" hx-get=\"/documents?page=2\" hx-target=\"#results\" hx-push-url=\"false\""
    ));
    let html = body_string(t.get("/documents?page=2", &c).await).await;
    assert!(html.contains("rel=\"prev\""));
    assert!(!html.contains("rel=\"next\""));
    assert_eq!(html.matches("doc-item").count(), 1);
}

fn have_tesseract() -> bool {
    std::process::Command::new("which")
        .arg("tesseract")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[tokio::test(flavor = "multi_thread")]
async fn end_to_end_ocr_search() {
    if !have_tesseract() {
        println!("SKIP");
        return;
    }
    let t = TestApp::new();
    let c = t.session_for("alice");
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/scanned.pdf"
    ))
    .unwrap();
    upload_id(&t, &c, "scanned.pdf", "application/pdf", &bytes).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let html = body_string(t.hx_get("/search?q=versicherungsnummer", &c).await).await;
        if html.contains("doc-item") {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "OCR text never became searchable"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn web_input_caps_are_422() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let up = |fields: Vec<(&'static str, String)>, name: String| {
        let (t, c) = (&t, &c);
        async move {
            let f: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
            t.post_multipart(
                "/api/upload",
                &f,
                &[("file", &name, "application/octet-stream", b"hi")],
                c,
            )
            .await
            .status()
        }
    };
    assert_eq!(
        up(vec![("title", "t".repeat(301))], "a.bin".into()).await,
        422
    );
    assert_eq!(up(vec![], "f".repeat(256)).await, 422);
    let many = (0..51)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(up(vec![("tags", many)], "a.bin".into()).await, 422);
    assert_eq!(
        up(vec![("tags", "x".repeat(201))], "a.bin".into()).await,
        422
    );
    // The limits themselves are fine.
    let fifty = (0..50)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        up(
            vec![("title", "t".repeat(300)), ("tags", fifty)],
            "g".repeat(255)
        )
        .await,
        200
    );

    let id = upload_id(&t, &c, "b.bin", "application/octet-stream", b"data2").await;
    let edit = |title: String, tags: String| {
        let (t, c, id) = (&t, &c, &id);
        async move {
            t.post_form(
                &format!("/documents/{id}"),
                &[("title", &title), ("date", ""), ("tags", &tags)],
                c,
            )
            .await
            .status()
        }
    };
    assert_eq!(edit("t".repeat(301), String::new()).await, 422);
    let many = (0..51)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(edit("ok".into(), many).await, 422);
    assert_eq!(edit("ok".into(), "x".repeat(201)).await, 422);
    assert_eq!(edit("t".repeat(300), "x".repeat(200)).await, 303);
}

#[tokio::test(flavor = "multi_thread")]
async fn notes_edit_roundtrip_web() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "hand.bin", "application/octet-stream", b"data").await;
    let path = format!("/documents/{id}");

    let resp = t
        .post_form(
            &path,
            &[
                ("title", "Handwritten"),
                ("date", ""),
                ("tags", "a"),
                ("notes", "  tiramisu <b>recipe</b> "),
            ],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);

    let html = body_string(t.get(&path, &c).await).await;
    assert!(
        html.contains("tiramisu &#60;b&#62;recipe&#60;/b&#62;"),
        "{html}"
    );
    assert!(!html.contains("<b>recipe"));
    assert!(html.contains("<textarea id=\"notes\""));
    assert!(html.contains("recognised by OCR") || html.contains("Text"));

    // Searchable like the title.
    let list = body_string(t.get("/search?q=tiramisu", &c).await).await;
    assert!(list.contains("Handwritten"), "{list}");

    // Cleared again.
    let resp = t
        .post_form(
            &path,
            &[
                ("title", "Handwritten"),
                ("date", ""),
                ("tags", "a"),
                ("notes", ""),
            ],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    let list = body_string(t.get("/search?q=tiramisu", &c).await).await;
    assert!(!list.contains("Handwritten"));

    // Over the cap.
    let resp = t
        .post_form(&path, &[("title", "x"), ("notes", &"a".repeat(2001))], &c)
        .await;
    assert_eq!(resp.status(), 422);

    // The transcription badge.
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| personal_media::user_db::set_transcription(conn, &id, "hi", 1_700_000_000))
        .unwrap();
    let html = body_string(t.get(&path, &c).await).await;
    assert!(html.contains("transcribed by an AI assistant"), "{html}");
}

/// Whether the "Needs transcription" checkbox is rendered checked.
fn checkbox_checked(html: &str) -> bool {
    let at = html.find("name=\"needs_transcription\"").expect("checkbox");
    let end = html[at..].find('>').unwrap();
    html[at..at + end].contains(" checked")
}

#[tokio::test]
async fn needs_transcription_filter_and_pagination_url() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let hw = upload(
        &t,
        &c,
        "a.bin",
        "application/octet-stream",
        b"hand",
        &[("tags", "handwritten")],
    )
    .await;
    upload_id(&t, &c, "b.bin", "application/octet-stream", b"other").await;
    let hw_id = hw["id"].as_str().unwrap();

    let html = body_string(t.get("/search?needs_transcription=1", &c).await).await;
    assert_eq!(html.matches("doc-item").count(), 1, "{html}");
    assert!(checkbox_checked(&html));
    let all = body_string(t.get("/documents", &c).await).await;
    assert_eq!(all.matches("doc-item").count(), 2);
    // The filter lives on /search only; the list has no such control.
    assert!(!all.contains("name=\"needs_transcription\""));
    let search = body_string(t.get("/search", &c).await).await;
    assert!(!checkbox_checked(&search));

    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| personal_media::user_db::set_transcription(conn, hw_id, "text", 5))
        .unwrap();
    let html = body_string(t.get("/search?needs_transcription=1", &c).await).await;
    assert_eq!(html.matches("doc-item").count(), 0);
}

#[tokio::test]
async fn needs_transcription_kept_in_pagination() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    for i in 0..51 {
        upload(
            &t,
            &c,
            "f.bin",
            "application/octet-stream",
            format!("hw {i}").as_bytes(),
            &[("tags", "handwritten")],
        )
        .await;
        upload_id(
            &t,
            &c,
            "g.bin",
            "application/octet-stream",
            format!("plain {i}").as_bytes(),
        )
        .await;
    }
    let html = body_string(t.get("/search?needs_transcription=1", &c).await).await;
    assert_eq!(html.matches("doc-item").count(), 50);
    assert!(
        html.contains("href=\"/search?needs_transcription=1&#38;page=2\""),
        "{html}"
    );
    // Page 2 holds the one remaining handwritten document, not plain ones.
    let html = body_string(t.get("/search?needs_transcription=1&page=2", &c).await).await;
    assert_eq!(html.matches("doc-item").count(), 1);
    assert!(!html.contains("rel=\"next\""));
    // Any other value is off and not forwarded.
    // (/search lists nothing without a query or filter, so a tag filter stands in
    // for the old unfiltered list.)
    let html = body_string(
        t.get("/search?needs_transcription=yes&tag=handwritten", &c)
            .await,
    )
    .await;
    assert!(!checkbox_checked(&html));
    assert!(
        html.contains("href=\"/search?tag=handwritten&#38;page=2\""),
        "{html}"
    );
    // "yes" is off, not on: a plain (non-handwritten) document still matches.
    upload(
        &t,
        &c,
        "p.bin",
        "application/octet-stream",
        b"plain tagged",
        &[("tags", "plainone")],
    )
    .await;
    let html = body_string(
        t.get("/search?needs_transcription=yes&tag=plainone", &c)
            .await,
    )
    .await;
    assert_eq!(html.matches("doc-item").count(), 1, "{html}");
    let html = body_string(
        t.get("/search?needs_transcription=1&tag=plainone", &c)
            .await,
    )
    .await;
    assert_eq!(html.matches("doc-item").count(), 0, "{html}");
}

#[tokio::test(flavor = "multi_thread")]
async fn needs_transcription_with_words_search() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload(
        &t,
        &c,
        "hw.txt",
        "text/plain",
        b"zebra stripes",
        &[("tags", "handwritten")],
    )
    .await;
    upload_id(&t, &c, "plain.txt", "text/plain", b"zebra herd").await;
    wait_extracted(&t, &c, "herd").await;
    wait_extracted(&t, &c, "stripes").await;
    let both = body_string(t.get("/search?q=zebra", &c).await).await;
    assert_eq!(both.matches("doc-item").count(), 2, "{both}");
    let one = body_string(t.get("/search?q=zebra&needs_transcription=1", &c).await).await;
    assert_eq!(one.matches("doc-item").count(), 1, "{one}");
    assert!(one.contains(">handwritten<"));
    assert!(!one.contains("herd"));
}

async fn upload_at(t: &TestApp, c: &Client, name: &str, body: &[u8], tags: &str) -> String {
    let v = upload(
        t,
        c,
        name,
        "text/plain",
        body,
        &[("title", name), ("tags", tags), ("date", "2024-05-05")],
    )
    .await;
    v["id"].as_str().unwrap().to_owned()
}

fn set_created(t: &TestApp, c: &Client, id: &str, ts: i64) {
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| {
        conn.execute(
            "UPDATE documents SET created_at = ?1 WHERE id = ?2",
            (ts, id),
        )?;
        Ok::<(), anyhow::Error>(())
    })
    .unwrap();
}

#[tokio::test]
async fn search_page_shows_form_and_hint() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let html = body_string(t.get("/search", &c).await).await;
    assert!(html.contains("<title>Search"), "{html}");
    assert!(html.contains("role=\"search\""));
    assert!(html.contains("id=\"q\""));
    assert!(html.contains("Search your documents by words or meaning."));
    assert!(!html.contains("doc-item"));
    assert!(html.contains("<details"));
    assert!(!html.contains("<details class=\"filters-box\" open"));
    // The hint is also what a live (htmx) request without input gets.
    let part = body_string(t.hx_get("/search", &c).await).await;
    assert!(part.contains("Search your documents by words or meaning."));
    assert!(!part.contains("<html"));
    // Header nav has a Search link.
    assert!(html.contains("<a href=\"/search\">Search</a>"));
}

#[tokio::test(flavor = "multi_thread")]
async fn search_words_best_match_then_newest() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    // The older document is the stronger match (term repeated, short text).
    let old = upload_at(&t, &c, "older.txt", b"zebra zebra zebra", "").await;
    let new = upload_at(
        &t,
        &c,
        "newer.txt",
        b"one zebra among many other words that dilute the match here",
        "",
    )
    .await;
    wait_extracted_n(&t, &c, "zebra", 2).await;
    set_created(&t, &c, &old, 1_000_000);
    set_created(&t, &c, &new, 2_000_000);
    for url in ["/search?q=zebra", "/search?q=zebra&sort=best"] {
        let html = body_string(t.get(url, &c).await).await;
        assert!(
            html.find(&format!("/documents/{old}")).unwrap()
                < html.find(&format!("/documents/{new}")).unwrap(),
            "{url}: {html}"
        );
    }
    let html = body_string(t.get("/search?q=zebra&sort=newest", &c).await).await;
    assert!(
        html.find(&format!("/documents/{new}")).unwrap()
            < html.find(&format!("/documents/{old}")).unwrap(),
        "{html}"
    );
    assert!(
        html.contains("name=\"sort\" value=\"newest\" checked"),
        "{html}"
    );
}

#[tokio::test]
async fn search_filters_without_query_list_newest_and_hide_sort() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let a = upload_at(&t, &c, "a.txt", b"aaa", "red").await;
    let b = upload_at(&t, &c, "b.txt", b"bbb", "red").await;
    upload_at(&t, &c, "c.txt", b"ccc", "blue").await;
    set_created(&t, &c, &a, 1_000_000);
    set_created(&t, &c, &b, 2_000_000);
    let html = body_string(t.get("/search?tag=red", &c).await).await;
    assert_eq!(html.matches("doc-item").count(), 2, "{html}");
    assert!(
        html.find(&format!("/documents/{b}")).unwrap()
            < html.find(&format!("/documents/{a}")).unwrap()
    );
    // The switch is in the markup but hidden: nothing to rank without a query.
    assert!(
        html.contains("<fieldset class=\"mode\" id=\"sort-switch\" hidden>"),
        "{html}"
    );
    assert!(
        html.contains("<details class=\"filters-box\" open"),
        "{html}"
    );
    // With a query the switch is not hidden.
    let html = body_string(t.get("/search?q=aaa&tag=red", &c).await).await;
    assert!(
        html.contains("<fieldset class=\"mode\" id=\"sort-switch\">"),
        "{html}"
    );
    // The Meaning radio survives an empty query.
    let html = body_string(t.get("/search?mode=meaning", &c).await).await;
    assert!(html.contains("value=\"meaning\" checked"), "{html}");
    // app.js shows the switch as soon as a query is typed.
    assert!(include_str!("../static/app.js").contains("sort-switch"));
}

#[tokio::test(flavor = "multi_thread")]
async fn search_htmx_returns_partial() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "n.txt", b"Vertrag mit Inhalt", "").await;
    wait_extracted(&t, &c, "vertrag").await;
    let resp = t.hx_get("/search?q=vertrag&sort=newest", &c).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("vary").unwrap(), "HX-Request");
    let html = body_string(resp).await;
    assert!(!html.contains("<html"));
    assert!(!html.contains("<form"));
    assert!(html.contains("doc-item"));
}

#[tokio::test]
async fn old_documents_search_url_redirects() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let resp = t.get("/documents?q=x&tag=y", &c).await;
    assert_eq!(resp.status(), 303);
    assert_eq!(resp.headers().get("location").unwrap(), "/search?q=x&tag=y");
    for qs in [
        "tag=a",
        "from=2020-01-01",
        "to=2020-01-01",
        "needs_transcription=1",
        "mode=meaning&q=z",
        "sort=newest",
    ] {
        let resp = t.get(&format!("/documents?{qs}"), &c).await;
        assert_eq!(resp.status(), 303, "{qs}");
        assert_eq!(
            resp.headers().get("location").unwrap().to_str().unwrap(),
            format!("/search?{qs}")
        );
    }
    // Plain and paged lists are not redirected.
    assert_eq!(t.get("/documents", &c).await.status(), 200);
    assert_eq!(t.get("/documents?page=2", &c).await.status(), 200);
}

#[tokio::test]
async fn search_pagination_keeps_sort_and_filters() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    for i in 0..51 {
        upload_at(&t, &c, "f.txt", format!("doc {i}").as_bytes(), "red").await;
    }
    let html = body_string(
        t.get(
            "/search?tag=red&from=2000-01-01&to=2100-01-01&sort=newest",
            &c,
        )
        .await,
    )
    .await;
    let next = html
        .split("href=\"")
        .filter(|s| s.contains("rel=\"next\""))
        .map(|s| s.split('"').next().unwrap().to_owned())
        .next()
        .expect("next link");
    assert!(next.starts_with("/search?"), "{next}");
    for p in [
        "tag=red",
        "from=2000-01-01",
        "to=2100-01-01",
        "sort=newest",
        "page=2",
    ] {
        assert!(next.contains(p), "{p} missing from {next}");
    }
}

#[tokio::test]
async fn documents_page_has_no_search_form() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let html = body_string(t.get("/documents", &c).await).await;
    assert!(!html.contains("role=\"search\""), "{html}");
    assert!(!html.contains("id=\"q\""), "{html}");
    assert!(!html.contains("name=\"tag\""), "{html}");
    assert!(html.contains("id=\"dropzone\""), "{html}");
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test]
async fn documents_list_grouped_by_day() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let fresh = upload_at(&t, &c, "fresh.txt", b"fresh", "").await;
    let old = upload_at(&t, &c, "old.txt", b"old", "").await;
    // Midnight-relative, so the groups do not depend on the time of day.
    let now = now_secs();
    let midnight = now - now.rem_euclid(86_400);
    set_created(&t, &c, &fresh, midnight);
    let old_ts = midnight - 40 * 86_400;
    set_created(&t, &c, &old, old_ts);
    let html = body_string(t.get("/documents", &c).await).await;
    let old_month = {
        let d = time::OffsetDateTime::from_unix_timestamp(old_ts).unwrap();
        format!("{} {}", d.month(), d.year())
    };
    let today = html
        .find("<h2 class=\"day-group\">Today</h2>")
        .expect(&html);
    let month = html
        .find(&format!("<h2 class=\"day-group\">{old_month}</h2>"))
        .expect(&html);
    assert!(today < month, "{html}");
    assert!(
        today < html.find(&format!("/documents/{fresh}")).unwrap()
            && html.find(&format!("/documents/{fresh}")).unwrap() < month
            && month < html.find(&format!("/documents/{old}")).unwrap(),
        "{html}"
    );
    // One heading per group, not per row.
    assert_eq!(html.matches("day-group").count(), 2, "{html}");
    // Search results stay ungrouped.
    let s = body_string(t.get("/search?tag=", &c).await).await;
    assert!(!s.contains("day-group"), "{s}");
}

#[tokio::test]
async fn day_groups_ignore_bad_tz_cookie() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_at(&t, &c, "late.txt", b"late", "").await;
    // Half an hour either side of UTC midnight, with a +-60 minute cookie that
    // moves it across the boundary: every case is far from the real midnights.
    let now = now_secs();
    let midnight = now - now.rem_euclid(86_400);
    let (ts, cookie, utc_label, local_label) = if now.rem_euclid(86_400) < 23 * 3600 {
        (midnight - 1_800, "pm_tz=60", "Yesterday", "Today")
    } else {
        (midnight + 1_800, "pm_tz=-60", "Today", "Yesterday")
    };
    set_created(&t, &c, &id, ts);
    let get = |cookie: Option<&'static str>| {
        let t = &t;
        let c = &c;
        async move {
            let mut value = format!("__Host-pm_session={}", c.cookie);
            if let Some(extra) = cookie {
                value = format!("{value}; {extra}");
            }
            let req = builder(Method::GET, "/documents", c)
                .header(header::COOKIE, value)
                .body(Body::empty())
                .unwrap();
            let resp = t.request(req).await;
            assert_eq!(resp.status(), 200, "{cookie:?}");
            body_string(resp).await
        }
    };
    let none = get(None).await;
    assert!(none.contains(&format!(">{utc_label}</h2>")), "{none}");
    for bad in ["pm_tz=abc", "pm_tz=999999"] {
        let html = get(Some(bad)).await;
        assert!(
            html.contains(&format!(">{utc_label}</h2>")),
            "{bad}: {html}"
        );
        let heading = |h: &str| h[h.find("<h2").unwrap()..h.find("</h2>").unwrap()].to_owned();
        assert_eq!(heading(&html), heading(&none), "{bad}");
    }
    let html = get(Some(cookie)).await;
    assert!(html.contains(&format!(">{local_label}</h2>")), "{html}");
}

#[tokio::test]
async fn day_groups_use_separate_lists_and_search_has_one() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let a = upload_at(&t, &c, "a.txt", b"aaa", "red").await;
    let b = upload_at(&t, &c, "b.txt", b"bbb", "red").await;
    let now = now_secs();
    let midnight = now - now.rem_euclid(86_400);
    set_created(&t, &c, &a, midnight);
    set_created(&t, &c, &b, midnight - 40 * 86_400);
    let html = body_string(t.get("/documents", &c).await).await;
    assert_eq!(html.matches("<ul class=\"doc-list\">").count(), 2, "{html}");
    assert!(!html.contains("<li class=\"day-heading"), "{html}");
    let s = body_string(t.get("/search?tag=red", &c).await).await;
    assert_eq!(s.matches("<ul class=\"doc-list\">").count(), 1, "{s}");
}

fn doc_state(
    t: &TestApp,
    c: &Client,
    id: &str,
) -> (Option<String>, Option<personal_media::user_db::DateSource>) {
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    let d = u
        .with_db(|conn| personal_media::user_db::get_document(conn, id))
        .unwrap()
        .unwrap();
    (d.document_date, d.date_source)
}

#[tokio::test(flavor = "multi_thread")]
async fn web_edit_sets_user_source() {
    use personal_media::user_db::DateSource;
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"data").await;
    assert_eq!(doc_state(&t, &c, &id), (None, None));
    let resp = t
        .post_form(
            &format!("/documents/{id}"),
            &[("title", "T"), ("date", "2023-05-06"), ("tags", "")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        doc_state(&t, &c, &id),
        (Some("2023-05-06".into()), Some(DateSource::User))
    );
    // An upload form with a date is the user's date too.
    let v = upload(
        &t,
        &c,
        "b.bin",
        "application/octet-stream",
        b"other",
        &[("date", "2022-01-02")],
    )
    .await;
    assert_eq!(
        doc_state(&t, &c, v["id"].as_str().unwrap()),
        (Some("2022-01-02".into()), Some(DateSource::User))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn web_clear_date_blocks_detection() {
    use personal_media::document_date::{detect, set_detected};
    use personal_media::user_db::DateSource;
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"data").await;
    // A real clear: the document has a date, the user removes it.
    t.post_form(
        &format!("/documents/{id}"),
        &[("title", "T"), ("date", "2023-05-06"), ("tags", "")],
        &c,
    )
    .await;
    let resp = t
        .post_form(
            &format!("/documents/{id}"),
            &[("title", "T"), ("date", ""), ("tags", "")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(doc_state(&t, &c, &id), (None, Some(DateSource::User)));
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    let today = time::Date::from_calendar_date(2026, time::Month::November, 17).unwrap();
    let set = u
        .with_db(|conn| {
            set_detected(
                conn,
                &id,
                &detect("Rechnungsdatum 05.10.2026", today).unwrap(),
                5,
            )
        })
        .unwrap();
    assert!(!set);
    assert_eq!(doc_state(&t, &c, &id), (None, Some(DateSource::User)));
}

#[tokio::test(flavor = "multi_thread")]
async fn document_page_shows_date_hint() {
    use personal_media::user_db::{DateSource, update_document_meta_sourced};
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"data").await;
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    let set = |src: DateSource| {
        u.with_db(|conn| {
            // The source is only recorded when the date changes.
            conn.execute("UPDATE documents SET document_date = NULL", [])?;
            update_document_meta_sourced(
                conn,
                &id,
                None,
                Some(Some("2024-04-05")),
                None,
                None,
                src,
                9,
            )
        })
        .unwrap()
    };
    set(DateSource::Detected);
    let html = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
    assert!(html.contains("2024-04-05") && html.contains("found in text"));
    assert!(!html.contains("set by AI"));
    set(DateSource::Ai);
    let html = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
    assert!(html.contains("set by AI") && !html.contains("found in text"));
    set(DateSource::User);
    let html = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
    assert!(html.contains("2024-04-05"));
    assert!(!html.contains("set by AI") && !html.contains("found in text"));
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_without_date_change_keeps_detection_open() {
    use personal_media::document_date::{detect, set_detected};
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"data").await;
    // The form posts an empty date because the document has none yet.
    let resp = t
        .post_form(
            &format!("/documents/{id}"),
            &[("title", "Renamed"), ("date", ""), ("tags", "")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(doc_state(&t, &c, &id), (None, None));
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    let today = time::Date::from_calendar_date(2026, time::Month::November, 17).unwrap();
    assert!(
        u.with_db(|conn| set_detected(
            conn,
            &id,
            &detect("Rechnungsdatum 05.10.2026", today).unwrap(),
            5
        ))
        .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn resubmitting_the_same_date_keeps_detected_source() {
    use personal_media::user_db::{DateSource, update_document_meta_sourced};
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_id(&t, &c, "a.bin", "application/octet-stream", b"data").await;
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| {
        update_document_meta_sourced(
            conn,
            &id,
            None,
            Some(Some("2024-04-05")),
            None,
            None,
            DateSource::Detected,
            9,
        )
    })
    .unwrap();
    let resp = t
        .post_form(
            &format!("/documents/{id}"),
            &[("title", "New title"), ("date", "2024-04-05"), ("tags", "")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        doc_state(&t, &c, &id),
        (Some("2024-04-05".into()), Some(DateSource::Detected))
    );
    // A different date is the user's; clearing it records a user clear.
    t.post_form(
        &format!("/documents/{id}"),
        &[("title", "New title"), ("date", "2024-05-06"), ("tags", "")],
        &c,
    )
    .await;
    assert_eq!(doc_state(&t, &c, &id).1, Some(DateSource::User));
    t.post_form(
        &format!("/documents/{id}"),
        &[("title", "New title"), ("date", ""), ("tags", "")],
        &c,
    )
    .await;
    assert_eq!(doc_state(&t, &c, &id), (None, Some(DateSource::User)));
}

#[tokio::test(flavor = "multi_thread")]
async fn root_shows_folder_tiles_with_counts() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "Steuer", b"a", "Finance/Taxes").await;
    upload_at(&t, &c, "Wohnung", b"b", "Home").await;
    let html = body_string(t.get("/documents", &c).await).await;
    assert!(
        html.contains("href=\"/documents?folder=Finance\""),
        "{html}"
    );
    assert!(html.contains("href=\"/documents?folder=Home\""), "{html}");
    assert!(html.contains("folder-grid"));
    // The recent list is unchanged.
    assert!(html.contains("Steuer") && html.contains("Wohnung"));
}

#[tokio::test(flavor = "multi_thread")]
async fn folder_page_lists_direct_documents_and_subfolders() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "DirectDoc", b"a", "Finance").await;
    upload_at(&t, &c, "DeepDoc", b"b", "Finance/Taxes").await;
    upload_at(&t, &c, "ElsewhereDoc", b"c", "Home").await;
    let resp = t.get("/documents?folder=Finance", &c).await;
    assert_eq!(resp.status(), 200);
    let html = body_string(resp).await;
    assert!(html.contains("DirectDoc"), "{html}");
    assert!(!html.contains("DeepDoc"));
    assert!(!html.contains("ElsewhereDoc"));
    assert!(
        html.contains("href=\"/documents?folder=Finance%2FTaxes\""),
        "{html}"
    );
    assert!(!html.contains("folder=Home"));
    // An unknown folder is an empty page, not a 404.
    let none = t.get("/documents?folder=Nope%2FNothing", &c).await;
    assert_eq!(none.status(), 200);
    assert!(!body_string(none).await.contains("DirectDoc"));
}

#[tokio::test(flavor = "multi_thread")]
async fn folder_page_has_breadcrumb() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "Deep", b"a", "Finance/Taxes/2024").await;
    let html = body_string(t.get("/documents?folder=Finance%2FTaxes", &c).await).await;
    assert!(html.contains("class=\"breadcrumb\""), "{html}");
    assert!(html.contains("href=\"/documents\""));
    assert!(html.contains("href=\"/documents?folder=Finance\""));
    assert!(html.contains("Taxes"));
}

#[tokio::test(flavor = "multi_thread")]
async fn folder_view_hides_web_off_documents() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_at(&t, &c, "HiddenDoc", b"a", "Vault").await;
    upload_at(&t, &c, "ShownDoc", b"b", "Vault").await;
    set_access(&t, &c, &id, Some(Level::Off));
    let html = body_string(t.get("/documents?folder=Vault", &c).await).await;
    assert!(html.contains("ShownDoc"));
    assert!(!html.contains("HiddenDoc"));
    let root = body_string(t.get("/documents", &c).await).await;
    assert!(
        root.contains("<span class=\"muted folder-count\">1</span>"),
        "{root}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn folder_param_is_url_decoded_for_legacy_names() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    let id = upload_at(&t, &c, "LegacyDoc", b"a", "X").await;
    u.with_db(|conn| {
        conn.execute("UPDATE tags SET name = 'A/' WHERE name = 'X'", [])?;
        Ok::<(), anyhow::Error>(())
    })
    .unwrap();
    let root = body_string(t.get("/documents", &c).await).await;
    assert!(root.contains("href=\"/documents?folder=A%2F\""), "{root}");
    let html = body_string(t.get("/documents?folder=A%2F", &c).await).await;
    assert!(html.contains("LegacyDoc"), "{html} {id}");
}

#[tokio::test(flavor = "multi_thread")]
async fn folder_paging_keeps_folder_and_names_are_escaped() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    for i in 0..51 {
        upload_at(
            &t,
            &c,
            &format!("d{i}"),
            format!("{i}").as_bytes(),
            "R&D <b>",
        )
        .await;
    }
    let html = body_string(t.get("/documents?folder=R%26D%20%3Cb%3E", &c).await).await;
    assert!(html.contains("folder=R%26D+%3Cb%3E&#38;page=2"), "{html}");
    assert!(!html.contains("<b>"));
}

fn rename_tag_raw(t: &TestApp, c: &Client, from: &str, to: &str) {
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| {
        conn.execute("UPDATE tags SET name = ?1 WHERE name = ?2", (to, from))?;
        Ok::<(), anyhow::Error>(())
    })
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn whitespace_legacy_tag_is_reachable_by_raw_name() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "SpacedDoc", b"a", "X").await;
    rename_tag_raw(&t, &c, "X", " x ");
    let root = body_string(t.get("/documents", &c).await).await;
    assert!(root.contains("href=\"/documents?folder=+x+\""), "{root}");
    let html = body_string(t.get("/documents?folder=+x+", &c).await).await;
    assert!(html.contains("SpacedDoc"), "{html}");
    assert!(!html.contains("action=\"/folders/delete\""));
}

#[tokio::test(flavor = "multi_thread")]
async fn spaced_slash_legacy_tag_is_one_breadcrumb() {
    // `A / B` is listed at the root by its raw name, so its breadcrumb is one
    // crumb, not `A ` (a folder that does not exist) and ` B`.
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "SpacedDoc", b"a", "X").await;
    rename_tag_raw(&t, &c, "X", "A / B");
    let html = body_string(t.get("/documents?folder=A+%2F+B", &c).await).await;
    assert!(html.contains("SpacedDoc"), "{html}");
    let start = html.find("class=\"breadcrumb\"").expect("breadcrumb");
    let nav = &html[start..start + html[start..].find("</nav>").unwrap()];
    assert!(
        nav.contains("<span aria-current=\"page\">A / B</span>"),
        "{nav}"
    );
    assert!(!nav.contains("folder=A+\""), "{nav}");
    assert_eq!(nav.matches("<a ").count(), 1, "only the root link: {nav}");
}

#[tokio::test(flavor = "multi_thread")]
async fn empty_legacy_root_folder_can_be_deleted() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "D", b"a", "X").await;
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| {
        conn.execute("DELETE FROM documents", [])?;
        Ok::<(), anyhow::Error>(())
    })
    .unwrap();
    rename_tag_raw(&t, &c, "X", "A/");
    let html = body_string(t.get("/documents?folder=A%2F", &c).await).await;
    assert!(html.contains("action=\"/folders/delete\""), "{html}");
}

fn doc_tags_of(t: &TestApp, c: &Client, id: &str) -> Vec<String> {
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| personal_media::user_db::get_document(conn, id))
        .unwrap()
        .unwrap()
        .tags
}

#[tokio::test(flavor = "multi_thread")]
async fn create_folder_shows_empty_folder() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let resp = t
        .post_form(
            "/folders/create",
            &[("parent", ""), ("name", " Projects ")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(header_str(&resp, "location"), "/documents?folder=Projects");
    let root = body_string(t.get("/documents", &c).await).await;
    assert!(
        root.contains("href=\"/documents?folder=Projects\""),
        "{root}"
    );
    let resp = t
        .post_form(
            "/folders/create",
            &[("parent", "Projects"), ("name", "R&D 2026")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        header_str(&resp, "location"),
        "/documents?folder=Projects%2FR%26D+2026"
    );
    let html = body_string(t.get("/documents?folder=Projects%2FR%26D+2026", &c).await).await;
    // An empty folder offers the management forms, Delete included.
    assert!(html.contains("action=\"/folders/create\""), "{html}");
    assert!(html.contains("action=\"/folders/rename\""));
    assert!(html.contains("action=\"/folders/delete\""));
    assert!(html.contains("value=\"Projects/R&#38;D 2026\""), "{html}");
}

#[tokio::test(flavor = "multi_thread")]
async fn create_folder_rejects_bad_name() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let resp = t
        .post_form("/folders/create", &[("parent", ""), ("name", "a//b")], &c)
        .await;
    assert_eq!(resp.status(), 422);
    assert!(body_string(resp).await.contains("empty segment"));
    let resp = t
        .post_form("/folders/create", &[("parent", ""), ("name", "  ")], &c)
        .await;
    assert_eq!(resp.status(), 422);
    let root = body_string(t.get("/documents", &c).await).await;
    assert!(!root.contains("folder-grid"), "{root}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_folder_moves_documents_and_redirects() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_at(&t, &c, "TaxDoc", b"a", "Finance/Taxes").await;
    let resp = t
        .post_form(
            "/folders/rename",
            &[("from", "Finance"), ("to", "Money & Co")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        header_str(&resp, "location"),
        "/documents?folder=Money+%26+Co"
    );
    let html = body_string(t.get("/documents?folder=Money+%26+Co%2FTaxes", &c).await).await;
    assert!(html.contains("TaxDoc"), "{html}");
    assert_eq!(doc_tags_of(&t, &c, &id), ["Money & Co/Taxes"]);
    // Unknown source folder.
    let resp = t
        .post_form("/folders/rename", &[("from", "Nope"), ("to", "X")], &c)
        .await;
    assert_eq!(resp.status(), 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_onto_existing_shows_confirm_then_merges() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let a = upload_at(&t, &c, "DocA", b"a", "Old<i>").await;
    let b = upload_at(&t, &c, "DocB", b"b", "Dst").await;
    let resp = t
        .post_form("/folders/rename", &[("from", "Old<i>"), ("to", "Dst")], &c)
        .await;
    assert_eq!(resp.status(), 200);
    let html = body_string(resp).await;
    assert!(!html.contains("<i>"), "{html}");
    assert!(html.contains("Old&#60;i&#62;"), "{html}");
    assert!(html.contains("Dst"));
    assert!(html.contains("1 document"), "{html}");
    assert!(html.contains("name=\"confirm\" value=\"on\""), "{html}");
    assert!(html.contains("action=\"/folders/rename\""));
    // Nothing changed yet.
    assert_eq!(doc_tags_of(&t, &c, &a), ["Old<i>"]);
    let resp = t
        .post_form(
            "/folders/rename",
            &[("from", "Old<i>"), ("to", "Dst"), ("confirm", "on")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(header_str(&resp, "location"), "/documents?folder=Dst");
    assert_eq!(doc_tags_of(&t, &c, &a), ["Dst"]);
    assert_eq!(doc_tags_of(&t, &c, &b), ["Dst"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_onto_folder_existing_only_below_asks_without_a_count() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let a = upload_at(&t, &c, "DocA", b"a", "Src").await;
    upload_at(&t, &c, "DocB", b"b", "Dst/x").await;
    let resp = t
        .post_form("/folders/rename", &[("from", "Src"), ("to", "Dst")], &c)
        .await;
    assert_eq!(resp.status(), 200);
    let html = body_string(resp).await;
    assert!(html.contains("name=\"confirm\" value=\"on\""), "{html}");
    assert!(!html.contains("0 documents"), "{html}");
    assert!(
        html.contains("No documents are affected by the merge"),
        "{html}"
    );
    assert_eq!(doc_tags_of(&t, &c, &a), ["Src"]);
    let resp = t
        .post_form(
            "/folders/rename",
            &[("from", "Src"), ("to", "Dst"), ("confirm", "on")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(doc_tags_of(&t, &c, &a), ["Dst"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_merge_blocked_by_token_is_409() {
    use personal_media::user_db::{Access, Content, TokenMeta, TokenScope, insert_token_meta};
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "DocA", b"a", "Src").await;
    upload_at(&t, &c, "DocB", b"b", "Dst").await;
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| {
        let src: i64 =
            conn.query_row("SELECT id FROM tags WHERE name = 'Src'", [], |r| r.get(0))?;
        insert_token_meta(
            conn,
            &TokenMeta {
                id: "tok1".into(),
                name: "Claude <desktop>".into(),
                scope: TokenScope {
                    access: Access::Read,
                    content: Content::FullText,
                    tags: Some(vec![src]),
                },
                created_at: 1,
                last_used_at: None,
                grant: None,
            },
        )?;
        Ok::<(), anyhow::Error>(())
    })
    .unwrap();
    let resp = t
        .post_form(
            "/folders/rename",
            &[("from", "Src"), ("to", "Dst"), ("confirm", "on")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 409);
    // Plain text (served with nosniff), so the name needs no HTML escaping.
    assert!(header_str(&resp, "content-type").starts_with("text/plain"));
    let body = body_string(resp).await;
    assert!(body.contains("Claude <desktop>"), "{body}");
    assert!(body.contains("Edit them"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_into_itself_is_422() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "D", b"a", "A/B").await;
    let resp = t
        .post_form("/folders/rename", &[("from", "A"), ("to", "A/B/C")], &c)
        .await;
    assert_eq!(resp.status(), 422);
    let resp = t
        .post_form("/folders/rename", &[("from", "A"), ("to", "x//y")], &c)
        .await;
    assert_eq!(resp.status(), 422);
    assert!(body_string(resp).await.contains("empty segment"));
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_empty_folder_ok_and_nonempty_409() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "D", b"a", "Full").await;
    let resp = t
        .post_form(
            "/folders/create",
            &[("parent", "Empty"), ("name", "Sub")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    let resp = t
        .post_form("/folders/delete", &[("path", "Empty/Sub")], &c)
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(header_str(&resp, "location"), "/documents?folder=Empty");
    let resp = t
        .post_form("/folders/delete", &[("path", "Full")], &c)
        .await;
    assert_eq!(resp.status(), 409);
    let resp = t
        .post_form("/folders/delete", &[("path", "Nope")], &c)
        .await;
    assert_eq!(resp.status(), 404);
    let root = body_string(t.get("/documents", &c).await).await;
    assert!(root.contains("folder=Full"));
    assert!(!root.contains("folder=Empty%2FSub"));
    // The folder page of a non-empty folder has no Delete form.
    let html = body_string(t.get("/documents?folder=Full", &c).await).await;
    assert!(!html.contains("action=\"/folders/delete\""), "{html}");
}

#[tokio::test(flavor = "multi_thread")]
async fn doc_folder_picker_adds_tag() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    upload_at(&t, &c, "Other", b"o", "Home/Bills").await;
    let id = upload_at(&t, &c, "Doc", b"a", "x").await;
    let html = body_string(t.get(&format!("/documents/{id}"), &c).await).await;
    assert!(html.contains("<datalist id=\"folder-paths\">"), "{html}");
    assert!(html.contains("<option value=\"Home/Bills\">"), "{html}");
    assert!(html.contains("<option value=\"Home\">"), "{html}");
    assert!(html.contains("list=\"folder-paths\""));
    assert!(html.contains(&format!("action=\"/documents/{id}/folder\"")));
    let resp = t
        .post_form(
            &format!("/documents/{id}/folder"),
            &[("folder", " Home / Bills ")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(header_str(&resp, "location"), format!("/documents/{id}"));
    assert_eq!(doc_tags_of(&t, &c, &id), ["Home/Bills", "x"]);
    let resp = t
        .post_form(
            &format!("/documents/{id}/folder"),
            &[("folder", "a//b")],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 422);
    let resp = t
        .post_form("/documents/nope/folder", &[("folder", "A")], &c)
        .await;
    assert_eq!(resp.status(), 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn folder_routes_require_csrf() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_at(&t, &c, "D", b"a", "Keep").await;
    let doc_folder = format!("/documents/{id}/folder");
    let cases: [(&str, &[(&str, &str)]); 4] = [
        ("/folders/create", &[("parent", ""), ("name", "New")]),
        ("/folders/rename", &[("from", "Keep"), ("to", "Moved")]),
        ("/folders/delete", &[("path", "Keep")]),
        (&doc_folder, &[("folder", "Other")]),
    ];
    for (path, fields) in cases {
        let resp = t.post_form_raw(path, fields, &c).await;
        assert_eq!(resp.status(), 403, "{path}");
    }
    assert_eq!(doc_tags_of(&t, &c, &id), ["Keep"]);
    let root = body_string(t.get("/documents", &c).await).await;
    assert!(!root.contains("folder=New"));
}

#[tokio::test(flavor = "multi_thread")]
async fn long_folder_paths_stay_editable() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_at(&t, &c, "Doc", b"a", "Short").await;
    // A 200-character path: the folder cap, well above the old 64 tag cap.
    let long = format!("{}/{}", "a".repeat(100), "b".repeat(99));
    assert_eq!(long.chars().count(), 200);
    let resp = t
        .post_form("/folders/rename", &[("from", "Short"), ("to", &long)], &c)
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(doc_tags_of(&t, &c, &id), std::slice::from_ref(&long));
    // A plain edit keeps the long tag.
    let resp = t
        .post_form(
            &format!("/documents/{id}"),
            &[("title", "Renamed"), ("date", ""), ("tags", &long)],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    // The picker adds a second long folder.
    let other = "c".repeat(150);
    let resp = t
        .post_form(
            &format!("/documents/{id}/folder"),
            &[("folder", &other)],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(doc_tags_of(&t, &c, &id), [long.clone(), other]);
    // One character over the cap is still refused.
    let resp = t
        .post_form(
            &format!("/documents/{id}"),
            &[
                ("title", "Renamed"),
                ("date", ""),
                ("tags", &"x".repeat(201)),
            ],
            &c,
        )
        .await;
    assert_eq!(resp.status(), 422);
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_folder_blocked_by_token_is_409() {
    use personal_media::user_db::{Access, Content, TokenMeta, TokenScope, insert_token_meta};
    let t = TestApp::new();
    let c = t.session_for("alice");
    let u = t.state.sessions.get(&c.cookie).unwrap().unlocked;
    u.with_db(|conn| {
        conn.execute("INSERT INTO tags(name) VALUES ('inbox')", [])?;
        let id: i64 =
            conn.query_row("SELECT id FROM tags WHERE name = 'inbox'", [], |r| r.get(0))?;
        insert_token_meta(
            conn,
            &TokenMeta {
                id: "tok1".into(),
                name: "iPhone <scan>".into(),
                scope: TokenScope {
                    access: Access::ReadWrite,
                    content: Content::FullText,
                    tags: Some(vec![id]),
                },
                created_at: 1,
                last_used_at: None,
                grant: None,
            },
        )?;
        Ok::<(), anyhow::Error>(())
    })
    .unwrap();
    let resp = t
        .post_form("/folders/delete", &[("path", "inbox")], &c)
        .await;
    assert_eq!(resp.status(), 409);
    assert!(header_str(&resp, "content-type").starts_with("text/plain"));
    let body = body_string(resp).await;
    assert!(body.contains("iPhone <scan>"), "{body}");
    assert!(body.contains("Edit them in Settings first"), "{body}");
    let root = body_string(t.get("/documents", &c).await).await;
    assert!(root.contains("folder=inbox"), "{root}");
}

#[tokio::test(flavor = "multi_thread")]
async fn whitespace_folder_paging_keeps_raw_name() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    for i in 0..51 {
        upload_at(&t, &c, &format!("d{i}"), format!("{i}").as_bytes(), "X").await;
    }
    rename_tag_raw(&t, &c, "X", " x ");
    let html = body_string(t.get("/documents?folder=+x+", &c).await).await;
    assert!(html.contains("folder=+x+&#38;page=2"), "{html}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_folder_unchanged_is_a_no_op() {
    let t = TestApp::new();
    let c = t.session_for("alice");
    let id = upload_at(&t, &c, "D", b"a", "A/B").await;
    let resp = t
        .post_form("/folders/rename", &[("from", "A/B"), ("to", " A / B ")], &c)
        .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(header_str(&resp, "location"), "/documents?folder=A%2FB");
    assert_eq!(doc_tags_of(&t, &c, &id), ["A/B"]);
    // Into a real descendant is still refused.
    let resp = t
        .post_form("/folders/rename", &[("from", "A"), ("to", "A/B")], &c)
        .await;
    assert_eq!(resp.status(), 422);
}
