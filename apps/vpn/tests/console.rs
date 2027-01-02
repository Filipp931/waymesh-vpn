//! Exercise the shipped binary and two real loopback sockets. Listen addresses
//! come from the child's readiness messages. There are no timed startup waits.
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use serde_json::{Value, json};
use uuid::Uuid;
use waymesh_access::{Claim, DeviceProof};

const BIN: &str = env!("CARGO_BIN_EXE_vpn");
const GUEST: &str = "enroll.example.org";

fn init(dir: &Path, password: &str) -> bool {
    let mut child = Command::new(BIN)
        .args(["init", "--stdin", "--data-dir"])
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{password}").unwrap();
    let output = child.wait_with_output().unwrap();
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(password));
    }
    output.status.success()
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Console {
    local: Client,
    guest: Client,
    _process: ChildGuard,
}

impl Console {
    fn start(dir: &Path) -> Self {
        let mut process = ChildGuard(
            Command::new(BIN)
                .args([
                    "serve",
                    "--port",
                    "0",
                    "--public-origin",
                    "https://enroll.example.org",
                    "--guest-port",
                    "0",
                    "--data-dir",
                ])
                .arg(dir)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut output = BufReader::new(process.0.stdout.take().unwrap()).lines();
        let mut address = || -> SocketAddr {
            let line = output.next().expect("server failed to start").unwrap();
            let addr: SocketAddr = line.split_once("http://").unwrap().1.parse().unwrap();
            assert!(addr.ip().is_loopback());
            addr
        };
        let local = address();
        let guest = address();
        Self {
            local: Client {
                addr: local,
                host: local.to_string(),
                auth: String::new(),
            },
            guest: Client {
                addr: guest,
                host: GUEST.to_string(),
                auth: String::new(),
            },
            _process: process,
        }
    }
}

#[derive(Clone)]
struct Client {
    addr: SocketAddr,
    host: String,
    auth: String,
}

struct Response {
    status: u16,
    headers: String,
    body: String,
}

impl Client {
    fn send(&self, path: &str, body: Option<&Value>, extra: &str) -> Response {
        let mut stream = TcpStream::connect_timeout(&self.addr, Duration::from_secs(10)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let method = if body.is_some() { "POST" } else { "GET" };
        let data = body.map(Value::to_string).unwrap_or_default();
        let message = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n{}{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
            self.host,
            self.auth,
            extra,
            data.len()
        );
        stream.write_all(message.as_bytes()).unwrap();
        let mut output = String::new();
        stream.read_to_string(&mut output).unwrap();
        let (headers, body) = output.split_once("\r\n\r\n").unwrap();
        let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        Response {
            status,
            headers: headers.to_ascii_lowercase(),
            body: body.into(),
        }
    }

    fn call(&self, path: &str, data: Option<Value>, status: u16) -> Value {
        let result = self.send(path, data.as_ref(), "");
        assert_eq!(result.status, status, "{path}");
        assert!(result.headers.contains("cache-control: no-store"));
        assert!(!result.headers.contains("access-control-allow-origin"));
        let value: Value = serde_json::from_str(&result.body).unwrap();
        if status >= 400 {
            assert!(value["error"].is_string());
        }
        value
    }

    fn post(&self, path: &str, data: Value) -> Value {
        self.call(path, Some(data), 200)
    }

    fn login(&mut self, password: &str) {
        let session = self.post("/api/login", json!({"password":password}));
        self.auth = format!(
            "Authorization: Bearer {}\r\n",
            session["token"].as_str().unwrap()
        );
    }

    fn state(&self) -> Value {
        self.call("/api/state", None, 200)
    }

    fn enroll(&self, invite: &Value, key: &SigningKey) -> Value {
        let token = invite["token"].as_str().unwrap();
        let claim = Claim::sign(token, Uuid::new_v4(), "Test device", "Test OS", key).unwrap();
        let input = json!({"token":token, "claim":claim});
        let response = self.send(
            "/api/claim",
            Some(&input),
            "Origin: https://enroll.example.org\r\nX-Forwarded-For: 192.0.2.1\r\n",
        );
        assert_eq!(response.status, 200);
        let device: Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(device["peer_ip"], "127.0.0.1");
        assert_eq!(device["status"], "pending");
        assert_eq!(self.post("/api/claim", input), device);
        device
    }
}

fn proof(device: &Value, key: &SigningKey) -> Value {
    let id = Uuid::parse_str(device["id"].as_str().unwrap()).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    json!(DeviceProof::sign(id, Uuid::new_v4(), now, key))
}

#[test]
fn owner_pro_board_is_private_and_versioned() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("control");
    let password = Uuid::new_v4().to_string();
    assert!(init(&dir, &password));
    let Console {
        mut local,
        guest,
        _process,
    } = Console::start(&dir);
    guest.call("/api/pro", None, 404);
    guest.call("/api/pro/review", Some(json!({"version":0})), 404);
    local.call("/api/pro", None, 401);
    local.call("/api/pro/review", Some(json!({"version":0})), 401);
    local.login(&password);
    let initial = local.call("/api/pro", None, 200);
    assert_eq!(initial["version"], 0);
    let mut draft = initial.clone();
    draft["plan"]["hosts"] =
        json!([{"id":"host", "name":"New server", "server":"", "ssh_port":22, "fingerprint":""}]);
    let preview = local.post("/api/pro/review", draft.clone());
    assert_eq!(preview["saved"], false);
    assert_eq!(preview["valid"], false);
    assert_eq!(local.call("/api/pro", None, 200), initial);
    let first = local.post("/api/pro", draft.clone());
    assert_eq!(first["version"], 1);
    local.call("/api/pro", Some(initial), 409);
    local.call("/api/pro/review", Some(draft.clone()), 409);
    let report = local.post("/api/pro/review", json!({"version":1}));
    assert_eq!(report["saved"], true);
    assert_eq!(report["valid"], false);
    assert_eq!(report["issues"][0]["path"], "hosts[0].server");
    let mut malformed = first.clone();
    malformed["plan"]["hosts"][0]["password"] = json!("sensitive-test-value");
    let invalid = local.call("/api/pro", Some(malformed), 422);
    assert!(!invalid.to_string().contains("sensitive-test-value"));
    assert_eq!(local.call("/api/pro", None, 200), first);
    local.post("/api/logout", json!({}));
    local.call("/api/pro", Some(draft), 401);
    local.call("/api/pro", None, 401);
}

#[test]
fn owner_pro_operations_reject_another_tabs_revision_before_any_remote_work() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("control");
    let password = Uuid::new_v4().to_string();
    assert!(init(&dir, &password));
    let Console {
        mut local,
        mut guest,
        _process,
    } = Console::start(&dir);
    let anonymous = local.clone();
    local.login(&password);
    guest.auth.clone_from(&local.auth);
    let mut other = anonymous.clone();
    other.login(&password);
    let server = "192.0.2.17";
    let pin = format!("SHA256:{}", "A".repeat(43));
    let method = "2022-blake3-aes-128-gcm";
    let draft = json!({"version":0,"plan":{"schema":1,
        "hosts":[{"id":"h","name":"Server","server":server,"ssh_port":22,"fingerprint":pin}],
        "channels":[{"id":"c","name":"One","host_id":"h","role":"direct","port":24000,"method":method}],
        "groups":[{"id":"g","name":"Default","mode":"priority","channels":["c"]}],
        "rules":[{"id":"r","kind":"default","group_id":"g"}]
    }});
    let mut checkpoint = json!({"server":server,"ssh_port":22,"fingerprint":pin,
        "channels":[{"port":24000,"method":method}],
        "setup":{"device":false,"role":"direct","batch":false},
        "pro":{"version":0,"channel_id":"c","action":"create"}});
    let candidate = local.post("/api/pro/review", draft.clone());
    assert_eq!(candidate["valid"], true);
    assert_eq!(candidate["saved"], false);
    assert!(candidate["connection"].is_null());
    local.call("/api/vps/save-plan", Some(checkpoint.clone()), 409);
    guest.call("/api/pro", Some(draft.clone()), 404);
    let mut saved = local.post("/api/pro", draft);
    checkpoint["pro"]["version"] = json!(1);
    let setup = local.post("/api/vps/save-plan", checkpoint.clone());
    local.call("/api/vps/save-plan", Some(checkpoint), 409);
    let resume = local.post("/api/pro/review", json!({"version":1}));
    assert_eq!(resume["steps"][0]["setup_id"], setup["id"]);
    assert_eq!(resume["steps"][0]["action"], "resume");
    // Keep every target and setup ID unchanged. Only the version is stale.
    saved["plan"]["groups"][0]["name"] = json!("Renamed");
    let changed = other.post("/api/pro", saved);
    let before = other.state()["control_revision"].clone();
    let inventory = other.call("/api/vps", None, 200);
    let pro = json!({"version":1,"channel_id":"c","action":"resume"});
    let group = json!({"version":1,"group_id":"g"});
    let mut target = json!({"server":server,"ssh_port":22,"fingerprint":pin,
        "password":"synthetic-login","pro":pro});
    let mut preflight = target.clone();
    preflight["ports"] = json!([24000]);
    let mut packages = target.clone();
    packages["plan_id"] = setup["id"].clone();
    packages["packages"] = json!(["iproute2"]);
    packages["refresh_indexes"] = json!(false);
    target["setup_id"] = setup["id"].clone();
    target["device"] = json!(false);
    target["port"] = json!(24000);
    target["method"] = json!(method);
    let id = Uuid::new_v4();
    for (action, body) in [
        ("preflight", preflight),
        ("dependencies", packages),
        ("install", target),
        ("probe", json!({"id":id,"pro":pro})),
        ("connect", json!({"id":id,"pro":group})),
        (
            "pool",
            json!({"ids":[id,Uuid::new_v4()],"mode":"priority","pro":group}),
        ),
    ] {
        let url = format!("/api/vps/{action}");
        anonymous.call(&url, Some(body.clone()), 401);
        guest.call(&url, Some(body.clone()), 404);
        let status = if action == "install" && inventory["relay_available"] == false {
            503
        } else {
            409
        };
        let error = local.call(&url, Some(body), status);
        assert!(!error.to_string().contains("synthetic-login"));
    }
    let reviewed = local.post("/api/pro/review", json!({"version":2}));
    assert_eq!(reviewed["steps"], resume["steps"]);
    assert_eq!(local.call("/api/pro", None, 200), changed);
    assert_eq!(local.call("/api/vps", None, 200), inventory);
    assert_eq!(local.state()["control_revision"], before);
}

#[test]
fn owner_pro_inventory_rejects_unsaved_hosts_and_invalid_keys_before_ssh() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("control");
    let password = Uuid::new_v4().to_string();
    assert!(init(&dir, &password));
    let Console {
        mut local,
        guest,
        _process,
    } = Console::start(&dir);
    for path in ["/api/pro/zone", "/api/pro/access", "/api/pro/key"] {
        guest.call(path, Some(json!({})), 404);
        local.call(path, Some(json!({})), 401);
    }
    local.login(&password);
    let server = "192.0.2.9";
    let fingerprint = format!("SHA256:{}", "A".repeat(43));
    assert_eq!(
        local.post("/api/pro/zone", json!({"server":server})),
        json!({"zone":null,"source":null})
    );
    local.call("/api/pro/zone", Some(json!([server])), 400);
    let mut access = json!({"version":0,"host_id":"first","server":server,"ssh_port":22,
        "fingerprint":fingerprint,"password":"test-only"});
    local.call("/api/pro/access", Some(access.clone()), 409);
    let mut draft = local.call("/api/pro", None, 200);
    draft["plan"]["hosts"] = json!([{"id":"first","name":"First","server":server,
        "ssh_port":22,"fingerprint":fingerprint}]);
    let saved = local.post("/api/pro", draft);
    local.call("/api/pro/access", Some(access.clone()), 409);
    access["version"] = saved["version"].clone();
    local.call("/api/pro/key", Some(access.clone()), 400);
    let mut both = access.clone();
    both["private_key"] = json!("sensitive-test-value");
    local.call("/api/pro/access", Some(both), 400);
    let mut changed = access.clone();
    changed["ssh_port"] = json!(2200);
    local.call("/api/pro/access", Some(changed.clone()), 409);
    changed["public_key"] = json!("x");
    local.call("/api/pro/key", Some(changed), 409);
    for value in [
        json!(null),
        json!("-----BEGIN OPENSSH PRIVATE KEY-----"),
        json!("ssh-ed25519 invalid\nssh-ed25519 invalid"),
        json!({"sensitive-test-value":1}),
    ] {
        access["public_key"] = value;
        for action in ["key", "access"] {
            let report = local.call(&format!("/api/pro/{action}"), Some(access.clone()), 400);
            assert!(!report.to_string().contains("PRIVATE KEY"));
            assert!(!report.to_string().contains("sensitive-test-value"));
        }
    }
    assert_eq!(local.call("/api/pro", None, 200), saved);
}

#[test]
fn rejects_weak_setup_and_untrusted_origins() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("control");
    assert!(!init(&dir, "short"));
    let password = Uuid::new_v4().to_string();
    assert!(init(&dir, &password));
    assert!(!init(&dir, &password));
    let Console {
        local,
        guest,
        _process,
    } = Console::start(&dir);
    let home = local.send("/", None, "");
    assert_eq!(home.status, 200);
    assert!(home.headers.contains("script-src 'nonce-"));
    assert!(home.headers.contains("frame-ancestors 'none'"));
    assert!(!home.body.contains("/* Device flow */"));
    assert!(!home.body.contains("/* VPS flow */"));
    assert!(!home.body.contains("/* GeoRU preview */"));
    let mut forged = local.clone();
    forged.host = "evil.example.org".into();
    forged.call("/api/state", None, 403);
    local.call("/api/state", None, 401);
    local.call("/api/state?x=1", None, 403);
    for header in [
        "Origin: https://evil.example.org\r\n",
        "Sec-Fetch-Site: cross-site\r\n",
        "Origin: null\r\n",
        "Origin: https://enroll.example.org\r\n",
    ] {
        assert_eq!(
            local
                .send("/api/login", Some(&json!({"password":password})), header)
                .status,
            403
        );
    }
    let malformed = local.send(
        "/api/login",
        Some(&json!({"password":password, "sensitive":true})),
        "",
    );
    assert_eq!(malformed.status, 422);
    assert!(!malformed.body.contains("sensitive"));
    assert!(!malformed.body.contains(&password));
    guest.call("/api/login", Some(json!({"password":password})), 404);
    guest.call("/api/preview", Some(json!({"token":"x".repeat(8192)})), 413);
    local.call(
        "/api/login",
        Some(json!({"password":"x".repeat(8192)})),
        413,
    );
    local.call("/api/backup", Some(json!({})), 401);
    local.call("/api/vps", None, 401);
    local.call("/api/georu", None, 401);
    for action in ["refresh", "auto", "preview"] {
        local.call(&format!("/api/georu/{action}"), Some(json!({})), 401);
    }
    local.call("/api/vps/batch", Some(json!({})), 401);
    for action in [
        "trial-options",
        "trial",
        "trial-cleanup",
        "change",
        "reconcile",
    ] {
        let path = format!("/api/vps/{action}");
        local.call(&path, Some(json!({})), 401);
        guest.call(&path, Some(json!({})), 404);
    }
    local.call("/api/vps/forget-plan", Some(json!({})), 401);
    for action in ["preflight", "dependencies", "save-plan"] {
        local.call(&format!("/api/vps/{action}"), Some(json!({})), 401);
        local.call(
            &format!("/api/vps/{action}"),
            Some(json!({"private_key":"x".repeat(81920)})),
            413,
        );
    }
    local.call("/api/vps/pool", Some(json!({})), 401);
    local.call("/api/vps/export", Some(json!({"id":Uuid::new_v4()})), 401);
    local.call(
        "/api/vps/discover",
        Some(json!({"server":"192.0.2.1","ssh_port":22})),
        401,
    );
    local.call(
        "/api/vps/install",
        Some(json!({"private_key":"x".repeat(81920)})),
        413,
    );
    local.call(
        "/api/login",
        Some(json!({"password":"x".repeat(1025)})),
        401,
    );
}

#[test]
fn enrollment_is_group_scoped_and_proofs_are_one_use() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("control");
    let password = Uuid::new_v4().to_string();
    assert!(init(&dir, &password));
    let Console {
        mut local,
        guest,
        _process,
    } = Console::start(&dir);
    local.login(&password);
    let mut proxy = guest.clone();
    proxy.auth.clone_from(&local.auth);
    proxy.call("/api/state", None, 404);
    proxy.call("/api/backup", Some(json!({})), 404);
    proxy.call("/api/vps", None, 404);
    proxy.call("/api/georu", None, 404);
    for action in ["refresh", "auto", "preview"] {
        proxy.call(&format!("/api/georu/{action}"), Some(json!({})), 404);
    }
    let geo = local.call("/api/georu", None, 200);
    assert_eq!(geo["automatic"], false);
    assert_eq!(geo["fresh"], false);
    assert!(geo["version"].is_null());
    assert_eq!(local.post("/api/georu/auto", json!({"enabled":false})), geo);
    for (ip, decision) in [
        ("32.0.0.1", "tunnel"),
        ("192.168.1.1", "local"),
        ("2001:db8::1", "blocked"),
    ] {
        let response = local.post(
            "/api/georu/preview",
            json!({"ip":ip,"port":443,"transport":"tcp"}),
        );
        assert_eq!(response["decision"], decision);
        assert_eq!(response["status"], geo);
        assert!(!response.to_string().contains(ip));
    }
    for bad in [
        json!({"ip":"invalid.example","port":443,"transport":"tcp"}),
        json!({"ip":"32.0.0.1","port":0,"transport":"udp"}),
        json!({"ip":"32.0.0.1","port":443,"transport":"icmp"}),
    ] {
        let reply = local.call("/api/georu/preview", Some(bad), 422);
        assert!(!reply.to_string().contains("invalid.example"));
    }
    local.call(
        "/api/georu/refresh",
        Some(json!({"url":"https://invalid.example"})),
        422,
    );
    assert!(!dir.join("geo").exists());
    for action in [
        "discover",
        "save-plan",
        "preflight",
        "dependencies",
        "install",
        "change",
        "reconcile",
        "batch",
        "forget-plan",
        "connect",
        "pool",
        "disconnect",
        "probe",
        "export",
        "remove",
    ] {
        proxy.call(&format!("/api/vps/{action}"), Some(json!({})), 404);
    }
    let vps = local.call("/api/vps", None, 200);
    for (action, extra) in [
        ("preflight", json!({"ports":[18000]})),
        (
            "dependencies",
            json!({"plan_id":Uuid::new_v4(),"packages":["iproute2"],"refresh_indexes":false}),
        ),
    ] {
        let mut input = json!({"server":"192.0.2.17","ssh_port":22,"fingerprint":"invalid","password":password});
        input
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let url = format!("/api/vps/{action}");
        let reply = local.call(&url, Some(input.clone()), 400);
        assert!(!reply.to_string().contains(&password));
        input["unexpected"] = json!(password);
        let reply = local.call(&url, Some(input), 422);
        assert!(!reply.to_string().contains(&password));
    }
    let malformed = local.send(
        "/api/vps/discover",
        Some(&json!({"server":"192.0.2.1","ssh_port":22,"password":password})),
        "",
    );
    assert_eq!(malformed.status, 422);
    assert!(!malformed.body.contains(&password));
    let malformed = local.send(
        "/api/vps/batch",
        Some(&json!({
            "server":"192.0.2.17","ssh_port":22,"device":false,"fingerprint":"invalid",
            "password":password,"channels":[{"port":18000,"method":password}]
        })),
        "",
    );
    assert_eq!(malformed.status, 422);
    assert!(!malformed.body.contains(&password));
    assert_eq!(vps["installations"], json!([]));
    assert_eq!(vps["drafts"], json!([]));
    assert_eq!(vps["trial_pending"], json!([]));
    for action in [
        "trial-options",
        "trial",
        "trial-cleanup",
        "change",
        "reconcile",
    ] {
        let path = format!("/api/vps/{action}");
        let rejected = local.call(&path, Some(json!({"server": password})), 400);
        assert!(!rejected.to_string().contains(&password));
    }
    let plan = json!({
        "server":"192.0.2.17", "ssh_port":22, "fingerprint":format!("SHA256:{}", "A".repeat(43)),
        "channels":[{"port":18000,"method":"2022-blake3-aes-256-gcm"}],
        "setup":{"device":false,"role":"direct","batch":false}
    });
    let mut invalid_plan = plan.clone();
    invalid_plan["setup"]["private_key"] = json!(password);
    let rejected = local.call("/api/vps/save-plan", Some(invalid_plan), 422);
    assert!(!rejected.to_string().contains(&password));
    let checkpoint = local.post("/api/vps/save-plan", plan.clone());
    let mut expected = plan.clone();
    expected["id"] = checkpoint["id"].clone();
    let saved = local.call("/api/vps", None, 200);
    assert_eq!(saved["drafts"], json!([expected]));
    assert_eq!(saved["installations"], json!([]));
    local.call("/api/vps/save-plan", Some(plan), 409);
    local.post("/api/vps/forget-plan", checkpoint);
    assert_eq!(local.call("/api/vps", None, 200)["drafts"], json!([]));
    local.call(
        "/api/vps/forget-plan",
        Some(json!({"id":Uuid::new_v4()})),
        404,
    );
    assert_eq!(vps["connection"], "disconnected");
    assert_eq!(vps.get("pool"), Some(&Value::Null));
    let ids = [Uuid::new_v4(), Uuid::new_v4()];
    for mode in ["quality", "priority", "round_robin"] {
        local.call("/api/vps/pool", Some(json!({"ids":ids, "mode":mode})), 404);
    }
    for bad in [
        json!({"ids":ids,"mode":"quality","key":password}),
        json!({"ids":ids,"mode":"quality","server":"192.0.2.17"}),
        json!({"ids":ids,"mode":password}),
        json!({"ids":ids,"mode":{"quality":null}}),
        json!({"ids":[password],"mode":"priority"}),
        json!([ids, "quality"]),
    ] {
        let reply = local.send("/api/vps/pool", Some(&bad), "");
        assert!(matches!(reply.status, 400 | 422));
        assert!(!reply.body.contains(&password));
    }
    local.call(
        "/api/vps/pool",
        Some(json!({"ids":[ids[0], ids[0]],"mode":"priority"})),
        400,
    );
    local.call(
        "/api/vps/pool",
        Some(json!({"ids":ids,"mode":"x".repeat(1024)})),
        413,
    );
    assert!(vps["active_id"].is_null() && vps["error"].is_null());
    assert!(vps["relay_available"].is_boolean() && vps["worker_available"].is_boolean());
    assert_eq!(vps["busy"], false);
    for server in ["10.0.0.1", "100.64.0.1", "198.18.237.2"] {
        local.call(
            "/api/vps/discover",
            Some(json!({"server":server,"ssh_port":22})),
            400,
        );
    }
    for action in ["connect", "probe", "export"] {
        local.call(
            &format!("/api/vps/{action}"),
            Some(json!({"id":Uuid::new_v4()})),
            404,
        );
    }
    if vps["relay_available"] == false {
        local.call(
            "/api/vps/install",
            Some(json!({"server":"192.0.2.1","ssh_port":22,"port":25000,
            "device":false,"fingerprint":"invalid","password":password})),
            503,
        );
    }
    let mut invalid = local.clone();
    invalid.auth = "Authorization: Bearer invalid\r\n".into();
    invalid.call("/api/vps", None, 401);
    invalid.call(
        "/api/vps/pool",
        Some(json!({"ids":ids,"mode":"quality"})),
        401,
    );
    invalid.call(
        "/api/vps/remove",
        Some(json!({"id":Uuid::new_v4(),"fingerprint":"invalid","password":password})),
        401,
    );
    assert_eq!(local.state()["public_origin"], "https://enroll.example.org");
    local.call(
        "/api/groups",
        Some(json!({"name":"A","policy_group":"missing"})),
        400,
    );
    let group = local.post("/api/groups", json!({"name":"A","policy_group":"family"}));
    let other = local.post("/api/groups", json!({"name":"B","policy_group":"guests"}));
    let person = local.post(
        "/api/people",
        json!({"name":"Example","group_id":group["id"]}),
    );
    let issue = json!({"person_id":person["id"], "ttl_secs":300});
    let cancelled = local.post("/api/invites", issue.clone());
    local.post("/api/invites/cancel", json!({"invite_id":cancelled["id"]}));
    guest.call(
        "/api/preview",
        Some(json!({"token":cancelled["token"]})),
        410,
    );
    let invite = local.post("/api/invites", issue.clone());
    let token = json!({"token":invite["token"]});
    assert_eq!(
        guest.post("/api/preview", token.clone()),
        json!({"expires_at":invite["expires_at"]})
    );
    let key = SigningKey::generate(&mut OsRng);
    let device = guest.enroll(&invite, &key);
    let id = json!({"device_id":device["id"]});
    guest.call("/api/preview", Some(token), 410);
    let pending = proof(&device, &key);
    guest.call("/api/profile", Some(pending.clone()), 403);
    local.post("/api/devices/approve", id.clone());
    guest.call("/api/profile", Some(pending), 409);
    let once = proof(&device, &key);
    let profile = guest.post("/api/profile", once.clone());
    assert_eq!(profile["policy_group"], "family");
    assert_eq!(profile["policy_revision"], 1);
    guest.call("/api/profile", Some(once), 409);
    let change = json!({"person_id":person["id"], "expected_version":1, "group_id":other["id"]});
    local.post("/api/people/move", change.clone());
    local.call("/api/people/move", Some(change), 409);
    assert_eq!(
        guest.post("/api/profile", proof(&device, &key))["policy_group"],
        "guests"
    );
    local.post(
        "/api/groups/update",
        json!({"group_id":other["id"],"expected_version":1,"policy_group":"family"}),
    );
    assert_eq!(
        guest.post("/api/profile", proof(&device, &key))["policy_group"],
        "family"
    );
    local.post("/api/devices/revoke", id.clone());
    local.call("/api/devices/approve", Some(id), 409);
    guest.call("/api/profile", Some(proof(&device, &key)), 403);
    let invite = local.post("/api/invites", issue);
    let refused = guest.enroll(&invite, &SigningKey::generate(&mut OsRng));
    let rejected = local.post("/api/devices/reject", json!({"device_id":refused["id"]}));
    assert_eq!(rejected["status"], "rejected");
    assert_eq!(local.state()["devices"].as_array().unwrap().len(), 2);
    local.post("/api/logout", json!({}));
    local.call("/api/state", None, 401);
    local.call("/api/vps", None, 401);
}

#[test]
fn policy_simulation_cas_restart_and_verified_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("control");
    let password = Uuid::new_v4().to_string();
    assert!(init(&dir, &password));
    let mut server = Console::start(&dir);
    let local = &mut server.local;
    local.login(&password);
    let group = local.post("/api/groups", json!({"name":"A","policy_group":"family"}));
    let state = local.state();
    let mut input = json!({"policy":state["policy"],"group":"family","seq":0,"site":42,
        "health":state["health"],"down_edges":[]});
    let simulation = local.post("/api/simulate", input.clone());
    assert_eq!(
        simulation["paths"],
        json!([{"path":[1,3],"count":70},{"path":[2,3],"count":30}])
    );
    input["down_edges"] = json!([{"from":1,"to":3},{"from":2,"to":3}]);
    let failover = local.post("/api/simulate", input.clone());
    assert_eq!(failover["decision"]["path"], json!([1, 4]));
    input["health"][3]["online"] = json!(false);
    let failed = local.post("/api/simulate", input.clone());
    assert_eq!(failed["decision"]["status"], "denied");
    assert_eq!(failed["denied"], 100);
    input["group"] = json!("guests");
    let guests = local.post("/api/simulate", input.clone());
    assert_eq!(guests["decision"]["path"], json!([5]));
    let mut save = json!({"policy":input["policy"],"health":input["health"]});
    let mut broken = save.clone();
    broken["health"][1]["loss_bp"] = json!(10001);
    local.call("/api/policy", Some(broken), 400);
    let mut detached = save.clone();
    detached["policy"]["groups"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    local.call("/api/policy", Some(detached), 409);
    save["policy"]["channels"][0]["name"] = json!("Edited entry");
    let saved = local.post("/api/policy", save.clone());
    assert_eq!(saved["policy"]["revision"], 2);
    local.call("/api/policy", Some(save), 409);
    assert_eq!(
        local.state()["control_revision"],
        state["control_revision"].as_u64().unwrap() + 1
    );
    let snapshot = local.post("/api/backup", json!({}));
    let archive = dir.join(snapshot["filename"].as_str().unwrap());
    let checkpoint = dir.join(snapshot["checkpoint"].as_str().unwrap());
    assert!(checkpoint.is_file());
    assert!(
        !fs::read(&archive)
            .unwrap()
            .windows(15)
            .any(|s| s == b"SQLite format 3")
    );
    let auth = local.auth.clone();
    drop(server);
    let mut restarted = Console::start(&dir);
    restarted.local.auth.clone_from(&auth);
    assert_eq!(restarted.local.state()["policy"], saved["policy"]);
    drop(restarted);

    let restored = tmp.path().join("restored");
    let recover = |destination: &Path| {
        Command::new(BIN)
            .arg("restore")
            .arg("--data-dir")
            .arg(destination)
            .arg("--archive")
            .arg(&archive)
            .arg("--checkpoint")
            .arg(&checkpoint)
            .arg("--network")
            .arg(snapshot["network_id"].as_str().unwrap())
            .arg("--key")
            .arg(dir.join("recovery.key"))
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(recover(&restored));
    assert!(!recover(&restored));
    let mut recovered = Console::start(&restored);
    recovered.local.auth = auth;
    recovered.local.call("/api/state", None, 401);
    recovered.local.login(&password);
    let state = recovered.local.state();
    assert_eq!(state["policy"], saved["policy"]);
    assert_eq!(state["health"], saved["health"]);
    assert_eq!(state["groups"][0], group);
    let invalid = proof(
        &json!({"id":Uuid::new_v4()}),
        &SigningKey::generate(&mut OsRng),
    );
    recovered.guest.call("/api/profile", Some(invalid), 503);
    let mut bytes = fs::read(&archive).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&archive, bytes).unwrap();
    let tampered = tmp.path().join("tampered");
    assert!(!recover(&tampered));
    assert!(!tampered.join("control.sqlite").exists());
    assert!(!init(&tampered, &password));
}
