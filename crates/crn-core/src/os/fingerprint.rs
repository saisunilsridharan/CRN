use crate::models::OsInfo;

#[derive(Debug, Clone)]
pub struct OsFingerprint {
    pub ttl: u8,
    pub window_size: u16,
    pub df_bit: bool,
}

struct OsSignature {
    name: &'static str,
    family: &'static str,
    ttl_range: (u8, u8),
    window_sizes: &'static [u16],
    df_bit: bool,
}

const OS_SIGNATURES: &[OsSignature] = &[
    OsSignature {
        name: "Linux 5.x/6.x",
        family: "Linux",
        ttl_range: (60, 64),
        window_sizes: &[29200, 65535, 64240],
        df_bit: true,
    },
    OsSignature {
        name: "Linux 4.x",
        family: "Linux",
        ttl_range: (60, 64),
        window_sizes: &[29200, 14600],
        df_bit: true,
    },
    OsSignature {
        name: "Windows 10/11",
        family: "Windows",
        ttl_range: (125, 128),
        window_sizes: &[65535, 64240, 8192],
        df_bit: true,
    },
    OsSignature {
        name: "Windows Server 2019/2022",
        family: "Windows",
        ttl_range: (125, 128),
        window_sizes: &[65535, 8192],
        df_bit: true,
    },
    OsSignature {
        name: "macOS",
        family: "macOS",
        ttl_range: (60, 64),
        window_sizes: &[65535],
        df_bit: true,
    },
    OsSignature {
        name: "FreeBSD",
        family: "BSD",
        ttl_range: (60, 64),
        window_sizes: &[65535],
        df_bit: true,
    },
    OsSignature {
        name: "Cisco IOS",
        family: "Cisco",
        ttl_range: (252, 255),
        window_sizes: &[4128],
        df_bit: false,
    },
];

pub fn identify_os(fingerprint: &OsFingerprint) -> Option<OsInfo> {
    let mut best_match: Option<(&OsSignature, u8)> = None;

    for sig in OS_SIGNATURES {
        let mut score: u8 = 0;

        // TTL match
        if fingerprint.ttl >= sig.ttl_range.0 && fingerprint.ttl <= sig.ttl_range.1 {
            score += 40;
        }

        // Window size match
        if sig.window_sizes.contains(&fingerprint.window_size) {
            score += 40;
        }

        // DF bit match
        if fingerprint.df_bit == sig.df_bit {
            score += 20;
        }

        if score >= 60 {
            if let Some((_, best_score)) = best_match {
                if score > best_score {
                    best_match = Some((sig, score));
                }
            } else {
                best_match = Some((sig, score));
            }
        }
    }

    best_match.map(|(sig, score)| OsInfo {
        name: sig.name.to_string(),
        accuracy: score,
        family: Some(sig.family.to_string()),
    })
}
