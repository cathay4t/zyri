//! Live Wi-Fi coverage using `mac80211_hwsim` and hostapd as a reference AP.
//!
//! Run explicitly as root:
//! `sudo cargo test -p zyri-wifi --test wifi_live -- --ignored`.

use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use zyri_model::{ErrorCode, WifiProfile, WifiSecurity};
use zyri_wifi::{WifiInterfaceConfig, WifiRuntimeLink, WifiService};

const PROFILE: &str = "wlan";
const CLIENT_WAIT: Duration = Duration::from_secs(60);

struct WifiTestEnv {
    client: String,
    ap: String,
    config_path: PathBuf,
    hostapd_log: PathBuf,
    hostapd: Option<Child>,
    loaded_module: bool,
}

impl WifiTestEnv {
    fn start() -> Self {
        assert_root();
        let before = wifi_interfaces();
        let loaded_module = if before.len() < 2 {
            let status = Command::new("modprobe")
                .args(["mac80211_hwsim", "radios=2"])
                .status()
                .expect("run modprobe");
            assert!(status.success(), "modprobe mac80211_hwsim failed");
            true
        } else {
            false
        };
        let interfaces = wait_for_interfaces(2);
        let mut interfaces = interfaces.into_iter();
        let client = interfaces.next().expect("client interface");
        let ap = interfaces.next().expect("AP interface");
        for interface in [&client, &ap] {
            let status = Command::new("ip")
                .args(["link", "set", interface, "up"])
                .status()
                .expect("bring hwsim interface up");
            assert!(status.success(), "failed to bring {interface} up");
        }
        let nonce = monotonic_nonce();
        let config_path = std::env::temp_dir().join(format!(
            "zyri-wifi-live-{}-{nonce}.conf",
            std::process::id()
        ));
        let hostapd_log = std::env::temp_dir()
            .join(format!("zyri-wifi-live-{}-{nonce}.log", std::process::id()));
        Self {
            client,
            ap,
            config_path,
            hostapd_log,
            hostapd: None,
            loaded_module,
        }
    }

    fn start_ap(&mut self, network: &WifiProfile, require_visible: bool) {
        self.stop_ap();
        let config = hostapd_config(&self.ap, network);
        fs::write(&self.config_path, config).expect("write hostapd config");
        let log =
            fs::File::create(&self.hostapd_log).expect("create hostapd log");
        let log_err = log.try_clone().expect("clone hostapd log");
        let child = Command::new("hostapd")
            .arg(&self.config_path)
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .expect("start hostapd");
        self.hostapd = Some(child);
        self.wait_ap_up();
        if require_visible {
            wait_for_scan_ssid(&self.client, &network.ssid);
        }
    }

    fn wait_ap_up(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(child) = self.hostapd.as_mut()
                && let Some(status) = child.try_wait().expect("poll hostapd")
            {
                let log =
                    fs::read_to_string(&self.hostapd_log).unwrap_or_default();
                let config =
                    fs::read_to_string(&self.config_path).unwrap_or_default();
                panic!(
                    "hostapd exited with {status}: {log}\nconfig:\n{config}"
                );
            }
            let state = fs::read_to_string(format!(
                "/sys/class/net/{}/operstate",
                self.ap
            ))
            .unwrap_or_default();
            if state.trim() == "up" {
                thread::sleep(Duration::from_millis(500));
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {} to become up",
                self.ap
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop_ap(&mut self) {
        if let Some(mut child) = self.hostapd.take() {
            let _ = child.kill();
            let _ = child.wait();
            thread::sleep(Duration::from_millis(500));
        }
    }

    fn client_config(&self, network: WifiProfile) -> WifiInterfaceConfig {
        WifiInterfaceConfig {
            profile: PROFILE.to_owned(),
            interface: self.client.clone(),
            enabled: true,
            networks: vec![network],
        }
    }
}

impl Drop for WifiTestEnv {
    fn drop(&mut self) {
        self.stop_ap();
        let _ = fs::remove_file(&self.config_path);
        let _ = fs::remove_file(&self.hostapd_log);
        if self.loaded_module {
            let _ = Command::new("modprobe")
                .args(["-r", "mac80211_hwsim"])
                .status();
        }
    }
}

#[test]
#[ignore = "requires root, mac80211_hwsim, and hostapd"]
fn live_open_wpa2_wpa3_hidden_wrong_password_and_reconnect() {
    let mut env = WifiTestEnv::start();

    let wpa2 = network(
        "Zyri-WPA2",
        WifiSecurity::Wpa2Psk,
        Some("correct horse battery"),
        false,
    );
    env.start_ap(&wpa2, true);

    let mut wrong = wpa2.clone();
    wrong.password = Some("definitely wrong".to_owned());
    let service = WifiService::start(vec![env.client_config(wrong)])
        .expect("start Wi-Fi");
    wait_for_auth_failure(&service);

    service
        .configure(vec![env.client_config(wpa2.clone())])
        .expect("configure correct WPA2 credentials");
    let first = wait_for_association(&service, "Zyri-WPA2");
    assert_eq!(
        first.observed.expect("WPA2 observation").security,
        WifiSecurity::Wpa2Psk
    );
    let first_generation = first.association_generation;
    let first_key = first.network_key.expect("network key");

    env.stop_ap();
    wait_for_offline(&service);

    env.start_ap(&wpa2, false);
    let reconnected = wait_for_association(&service, "Zyri-WPA2");
    assert!(reconnected.association_generation > first_generation);
    assert_eq!(reconnected.network_key.as_deref(), Some(first_key.as_str()));

    let wpa3_hidden = network(
        "Zyri-WPA3-Hidden",
        WifiSecurity::Wpa3Psk,
        Some("correct horse battery"),
        true,
    );
    env.start_ap(&wpa3_hidden, false);
    service
        .configure(vec![env.client_config(wpa3_hidden.clone())])
        .expect("configure WPA3");
    let wpa3 = wait_for_association(&service, "Zyri-WPA3-Hidden");
    assert_eq!(
        wpa3.observed.expect("WPA3 observation").security,
        WifiSecurity::Wpa3Psk
    );
    assert_ne!(wpa3.network_key, Some(first_key));

    let open = network("Zyri-Open", WifiSecurity::Open, None, false);
    env.start_ap(&open, false);
    service
        .configure(vec![env.client_config(open.clone())])
        .expect("configure open network");
    let open = wait_for_association(&service, "Zyri-Open");
    assert_eq!(
        open.observed.expect("open observation").security,
        WifiSecurity::Open
    );
}

fn network(
    ssid: &str,
    security: WifiSecurity,
    password: Option<&str>,
    hidden: bool,
) -> WifiProfile {
    WifiProfile {
        ssid: ssid.to_owned(),
        security,
        password: password.map(str::to_owned),
        priority: 10,
        bssid: None,
        hidden,
        roaming: true,
        roaming_threshold_dbm: -70,
    }
}

#[rustfmt::skip]
fn hostapd_config(interface: &str, network: &WifiProfile) -> String {
    let mut config = format!(
        "interface={interface}\ndriver=nl80211\nhw_mode=g\nchannel=1\nssid={}\n",
        network.ssid
    );
    if network.hidden {
        config.push_str("ignore_broadcast_ssid=1\n");
    }
    match network.security {
        WifiSecurity::Open => {}
        WifiSecurity::Wpa2Psk => {
            config.push_str(&format!(
                "wpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase={}\n",
                network.password.as_deref().expect("WPA2 password")
            ));
        }
        WifiSecurity::Wpa3Psk => {
            config.push_str(&format!(
                "wpa=2\nwpa_key_mgmt=SAE\nrsn_pairwise=CCMP\nieee80211w=2\nsae_password={}\n",
                network.password.as_deref().expect("WPA3 password")
            ));
        }
    }
    config
}

fn wait_for_association(service: &WifiService, ssid: &str) -> WifiRuntimeLink {
    let deadline = Instant::now() + CLIENT_WAIT;
    loop {
        let runtime = service.runtime();
        if let Some(link) = runtime.links.values().find(|link| {
            link.observed
                .as_ref()
                .is_some_and(|observed| observed.ssid == ssid)
        }) {
            return link.clone();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for SSID {ssid}: {runtime:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_auth_failure(service: &WifiService) {
    let deadline = Instant::now() + CLIENT_WAIT;
    loop {
        let runtime = service.runtime();
        if runtime.links.values().any(|link| {
            link.error.as_ref().is_some_and(|error| {
                error.code() == ErrorCode::AuthenticationFailed
            })
        }) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for authentication failure: {runtime:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_offline(service: &WifiService) {
    let deadline = Instant::now() + CLIENT_WAIT;
    loop {
        let runtime = service.runtime();
        if runtime.links.values().all(|link| link.observed.is_none()) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for AP loss: {runtime:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_scan_ssid(interface: &str, ssid: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let output = Command::new("iw")
            .args(["dev", interface, "scan"])
            .output()
            .expect("run iw scan");
        if output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .contains(&format!("SSID: {ssid}"))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for SSID {ssid} in scan: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        thread::sleep(Duration::from_millis(250));
    }
}

fn wait_for_interfaces(count: usize) -> BTreeSet<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let interfaces = wifi_interfaces();
        if interfaces.len() >= count {
            return interfaces;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {count} hwsim interfaces"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn wifi_interfaces() -> BTreeSet<String> {
    fs::read_dir("/sys/class/net")
        .expect("read /sys/class/net")
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            path.join("phy80211")
                .exists()
                .then(|| entry.file_name().to_string_lossy().into_owned())
        })
        .collect()
}

fn assert_root() {
    let output = Command::new("id").arg("-u").output().expect("run id -u");
    let uid = String::from_utf8_lossy(&output.stdout);
    assert_eq!(uid.trim(), "0", "live Wi-Fi tests require root");
}

fn monotonic_nonce() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}
