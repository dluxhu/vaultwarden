//! Codes for the authenticator secrets that users store in their vault. Reads them like Bitwarden's clients, so that the
//! codes match the ones the clients show.
//!
//! <https://github.com/bitwarden/sdk-internal/blob/main/crates/bitwarden-vault/src/totp.rs>

use totp_lite::{Sha1, Sha256, Sha512, totp_custom};
use url::Url;

enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
    Steam,
}

pub struct Totp {
    algorithm: Algorithm,
    digits: u32,
    pub period: u64,
    secret: Vec<u8>,
}

impl Totp {
    /// Reads a base32 secret, an `otpauth://` or a `steam://` URI. Unlike the clients, which fall back to the default,
    /// this returns `None` for an algorithm, number of digits or period that isn't supported.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().to_lowercase();
        let mut totp = Self {
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            secret: Vec::new(),
        };

        if text.starts_with("otpauth://") {
            let url = Url::parse(&text).ok()?;
            if url.host_str() == Some("hotp") {
                return None;
            }
            for (name, value) in url.query_pairs() {
                match name.as_ref() {
                    "algorithm" => {
                        totp.algorithm = match value.as_ref() {
                            "sha1" => Algorithm::Sha1,
                            "sha256" => Algorithm::Sha256,
                            "sha512" => Algorithm::Sha512,
                            _ => return None,
                        }
                    }
                    "digits" => totp.digits = value.parse::<u32>().ok().filter(|d| (6..=8).contains(d))?,
                    "period" => totp.period = value.parse::<u64>().ok().filter(|p| (10..=3600).contains(p))?,
                    "secret" => totp.secret = decode_base32(&value),
                    _ => {}
                }
            }
        } else if let Some(secret) = text.strip_prefix("steam://") {
            totp.algorithm = Algorithm::Steam;
            totp.secret = decode_base32(secret);
        } else {
            totp.secret = decode_base32(&text);
        }

        (!totp.secret.is_empty()).then_some(totp)
    }

    /// The code at `time`, in seconds since the Unix epoch.
    pub fn code(&self, time: u64) -> String {
        match self.algorithm {
            Algorithm::Sha1 => totp_custom::<Sha1>(self.period, self.digits, &self.secret, time),
            Algorithm::Sha256 => totp_custom::<Sha256>(self.period, self.digits, &self.secret, time),
            Algorithm::Sha512 => totp_custom::<Sha512>(self.period, self.digits, &self.secret, time),
            Algorithm::Steam => {
                const CHARS: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";
                // Ten digits hold the whole 31-bit value, which Steam writes with its own characters
                let mut value: usize =
                    totp_custom::<Sha1>(self.period, 10, &self.secret, time).parse().expect("a code of digits");
                let mut code = String::with_capacity(5);
                for _ in 0..5 {
                    code.push(char::from(CHARS[value % CHARS.len()]));
                    value /= CHARS.len();
                }
                code
            }
        }
    }

    /// The seconds until the code at `time` expires.
    pub fn remaining(&self, time: u64) -> u64 {
        self.period - time % self.period
    }
}

/// Like the clients, skips the characters that aren't base32 and drops the bits that don't fill a byte.
fn decode_base32(text: &str) -> Vec<u8> {
    let (mut buffer, mut bits) = (0_u32, 0);
    let mut bytes = Vec::with_capacity(text.len() * 5 / 8);
    for c in text.bytes() {
        let value = match c {
            b'a'..=b'z' => c - b'a',
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => continue,
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits).to_be_bytes()[3]);
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use data_encoding::BASE32;

    use super::Totp;

    /// RFC 6238, appendix B
    #[test]
    fn rfc_6238_codes() {
        let secret = "1234567890".repeat(7);
        for (algorithm, len, codes) in [
            ("SHA1", 20, ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]),
            ("SHA256", 32, ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]),
            ("SHA512", 64, ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]),
        ] {
            let secret = BASE32.encode(&secret.as_bytes()[..len]);
            let totp =
                Totp::parse(&format!("otpauth://totp/A:b?secret={secret}&algorithm={algorithm}&digits=8")).unwrap();
            let times = [59, 1_111_111_109, 1_111_111_111, 1_234_567_890, 2_000_000_000, 20_000_000_000];
            for (time, code) in times.into_iter().zip(codes) {
                assert_eq!(totp.code(time), code, "{algorithm} at {time}");
            }
        }
    }

    /// The test cases of Bitwarden's SDK, at 2023-01-01T00:00:00Z
    #[test]
    fn same_codes_as_the_clients() {
        for (text, code) in [
            ("WQIQ25BRKZYCJVYP", "194506"),
            ("wqiq25brkzycjvyp", "194506"),
            ("PIUDISEQYA", "829846"),
            ("PIUDISEQYA======", "829846"),
            ("PIUD1IS!EQYA=", "829846"),
            ("steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ", "7W6CJ"),
            ("StEam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ", "7W6CJ"),
            ("steam://ABCD123", "N26DF"),
            ("ddfdf", "932653"),
            ("HJSGFJHDFDJDJKSDFD", "000034"),
            ("xvdsfasdfasdasdghsgsdfg", "403786"),
            ("KAKFJWOSFJ12NWL", "093430"),
            ("otpauth://totp/test-account?secret=WQIQ25BRKZYCJVYP", "194506"),
            ("otpauth://totp/test-account?secret=%57QIQ25BRKZYCJVYP", "194506"),
        ] {
            let totp = Totp::parse(text).unwrap();
            assert_eq!(totp.code(1_672_531_200), code, "{text}");
        }
    }

    #[test]
    fn period_and_remaining_seconds() {
        let totp = Totp::parse("otpauth://totp/a?secret=WQIQ25BRKZYCJVYP&period=60").unwrap();
        assert_eq!(totp.period, 60);
        assert_eq!((totp.remaining(120), totp.remaining(121), totp.remaining(179)), (60, 59, 1));
        assert_eq!(totp.code(120), totp.code(179));
        assert_ne!(totp.code(179), totp.code(180));
    }

    #[test]
    fn malformed_secrets_are_refused() {
        for text in [
            "",
            "!",
            "a",
            "steam://",
            "otpauth://",
            "otpauth://totp/a",
            "otpauth://totp/a?secret=",
            "otpauth://hotp/a?secret=WQIQ25BRKZYCJVYP&counter=1",
            "otpauth://totp/a?secret=WQIQ25BRKZYCJVYP&algorithm=MD5",
            "otpauth://totp/a?secret=WQIQ25BRKZYCJVYP&digits=5",
            "otpauth://totp/a?secret=WQIQ25BRKZYCJVYP&digits=20",
            "otpauth://totp/a?secret=WQIQ25BRKZYCJVYP&period=0",
            "otpauth://totp/a?secret=WQIQ25BRKZYCJVYP&period=-30",
            "otpauth://totp/a?secret=WQIQ25BRKZYCJVYP&period=99999999999999999999",
        ] {
            assert!(Totp::parse(text).is_none(), "{text}");
        }
    }
}
