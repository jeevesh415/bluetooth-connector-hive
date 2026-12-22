//! Compact UDP auto-discovery beacon for router-free Hive peer discovery.
//!
//! Wire format (max 96 bytes):
//! `MAGIC (5B "HIVE1") | NODE_KIND (1B) | TCP_PORT (2B BE) | NAME_LEN (1B) | NAME (UTF-8, <= 64B)`

pub const BEACON_MAGIC: [u8; 5] = *b"HIVE1";
pub const DISCOVERY_PORT: u16 = 47822;
pub const MAX_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NodeKind {
    Android = 1,
    Desktop = 2,
}

impl NodeKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Android),
            2 => Some(Self::Desktop),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryBeacon {
    pub kind: NodeKind,
    pub tcp_port: u16,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconError {
    Truncated,
    BadMagic,
    UnknownNodeKind(u8),
    NameTooLong(usize),
    InvalidUtf8,
}

impl DiscoveryBeacon {
    pub fn encode(&self) -> Result<Vec<u8>, BeaconError> {
        let name_bytes = self.name.as_bytes();
        if name_bytes.len() > MAX_NAME_LEN {
            return Err(BeaconError::NameTooLong(name_bytes.len()));
        }
        let mut out = Vec::with_capacity(9 + name_bytes.len());
        out.extend_from_slice(&BEACON_MAGIC);
        out.push(self.kind as u8);
        out.extend_from_slice(&self.tcp_port.to_be_bytes());
        out.push(name_bytes.len() as u8);
        out.extend_from_slice(name_bytes);
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, BeaconError> {
        if buf.len() < 9 {
            return Err(BeaconError::Truncated);
        }
        if buf[..5] != BEACON_MAGIC {
            return Err(BeaconError::BadMagic);
        }
        let kind = NodeKind::from_u8(buf[5]).ok_or(BeaconError::UnknownNodeKind(buf[5]))?;
        let tcp_port = u16::from_be_bytes([buf[6], buf[7]]);
        let name_len = buf[8] as usize;
        if name_len > MAX_NAME_LEN {
            return Err(BeaconError::NameTooLong(name_len));
        }
        if buf.len() < 9 + name_len {
            return Err(BeaconError::Truncated);
        }
        let name = std::str::from_utf8(&buf[9..9 + name_len])
            .map_err(|_| BeaconError::InvalidUtf8)?
            .to_string();
        Ok(Self {
            kind,
            tcp_port,
            name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_roundtrip_and_bounds_check() {
        let b = DiscoveryBeacon {
            kind: NodeKind::Desktop,
            tcp_port: 47821,
            name: "workstation-01".to_string(),
        };
        let encoded = b.encode().unwrap();
        assert_eq!(DiscoveryBeacon::decode(&encoded).unwrap(), b);

        let too_long = DiscoveryBeacon {
            kind: NodeKind::Android,
            tcp_port: 47821,
            name: "x".repeat(MAX_NAME_LEN + 1),
        };
        assert_eq!(
            too_long.encode(),
            Err(BeaconError::NameTooLong(MAX_NAME_LEN + 1))
        );
    }
}
