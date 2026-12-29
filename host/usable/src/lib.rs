//! What a router checks before it takes a config. It does so again itself, but for the
//! first config that is too late: without one there is nobody to tell, and no way in.

use config::Config;

/// Why a router would refuse this config.
pub fn check(config: &Config) -> Result<(), String> {
    config.check().map_err(|e| e.to_string())?;
    // What the router does with it at once, before it takes the config.
    let mut settings = Box::new(router::Settings::NONE);
    settings.translate(config).map_err(|e| e.to_string())?;
    // The router has no room for this in its own check, and would blame the server.
    if let Some(config::Trust::Ca(ca)) = config.telemetry_tls.as_ref().map(|t| &t.trust)
        && !webtls::is_certificate(ca.der())
    {
        return Err("telemetry_tls.trust: \"ca\" is not a certificate".into());
    }
    Ok(())
}

/// The warning about a rule from [`Config::open_to_ipv6`].
pub fn not_for_ipv6(rule: &str) -> String {
    format!(
        "the firewall rule \"{rule}\" does not hold for IPv6, where a later rule lets the same \
         through: its set needs IPv6 networks, in [[ipv6.set]]"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../crates/config/example.toml");

    #[test]
    fn what_only_the_packet_path_refuses_is_found() {
        let good: Config = toml::from_str(EXAMPLE).unwrap();
        assert_eq!(check(&good), Ok(()));
        let rule = "\n[[firewall.rule]]\nname = \"odd\"\nfrom = \"lan\"\nto = \"wan\"\nstate = \"established\"\nverdict = \"reject\"\n";
        let bad: Config = toml::from_str(&format!("{EXAMPLE}{rule}")).unwrap();
        assert!(
            bad.check().is_ok(),
            "this test needs something that this allows"
        );
        assert!(check(&bad).is_err());
    }
}
