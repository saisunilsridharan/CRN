use crate::models::ServiceInfo;
use crate::service::probes::MatchRule;
use regex::Regex;

pub fn match_response(response: &[u8], rules: &[MatchRule]) -> Option<ServiceInfo> {
    let response_str = String::from_utf8_lossy(response);

    for rule in rules {
        let re = match Regex::new(&rule.pattern) {
            Ok(r) => r,
            Err(_) => continue,
        };

        if let Some(caps) = re.captures(&response_str) {
            let product = rule
                .product_group
                .and_then(|g| caps.get(g))
                .map(|m| m.as_str().trim().to_string());

            let version = rule
                .version_group
                .and_then(|g| caps.get(g))
                .map(|m| m.as_str().trim().to_string());

            let info = rule
                .info_group
                .and_then(|g| caps.get(g))
                .map(|m| m.as_str().trim().to_string());

            return Some(ServiceInfo {
                name: rule.service.clone(),
                product,
                version,
                info,
            });
        }
    }

    None
}
