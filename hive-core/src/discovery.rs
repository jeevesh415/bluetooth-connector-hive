//! Compact UDP auto-discovery beacon for router-free Hive peer discovery.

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
    TrailingBytes,
    BadMagic,
    UnknownNodeKind(u8),
    InvalidPort,
    EmptyName,
    NameTooLong(usize),
    InvalidNameChars,
    InvalidUtf8,
}

fn validate_name(name: &str) -> Result<(), BeaconError> {
    if name.trim().is_empty() {
        return Err(BeaconError::EmptyName);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(BeaconError::NameTooLong(name.len()));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(BeaconError::InvalidNameChars);
    }
    Ok(())
}

impl DiscoveryBeacon {
    pub fn encode(&self) -> Result<Vec<u8>, BeaconError> {
        if self.tcp_port == 0 {
            return Err(BeaconError::InvalidPort);
        }
        validate_name(&self.name)?;
        let name_bytes = self.name.as_bytes();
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
        if tcp_port == 0 {
            return Err(BeaconError::InvalidPort);
        }
        let name_len = buf[8] as usize;
        if name_len > MAX_NAME_LEN {
            return Err(BeaconError::NameTooLong(name_len));
        }
        if buf.len() < 9 + name_len {
            return Err(BeaconError::Truncated);
        }
        if buf.len() > 9 + name_len {
            return Err(BeaconError::TrailingBytes);
        }
        let name = std::str::from_utf8(&buf[9..9 + name_len])
            .map_err(|_| BeaconError::InvalidUtf8)?
            .to_string();
        validate_name(&name)?;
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
    fn beacon_roundtrip_and_validation() {
        let b = DiscoveryBeacon {
            kind: NodeKind::Desktop,
            tcp_port: 47821,
            name: "workstation-01".to_string(),
        };
        let encoded = b.encode().unwrap();
        assert_eq!(DiscoveryBeacon::decode(&encoded).unwrap(), b);

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(DiscoveryBeacon::decode(&trailing), Err(BeaconError::TrailingBytes));

        assert_eq!(
            DiscoveryBeacon { kind: NodeKind::Desktop, tcp_port: 0, name: "pc".into() }.encode(),
            Err(BeaconError::InvalidPort)
        );
        assert_eq!(
            DiscoveryBeacon { kind: NodeKind::Desktop, tcp_port: 1234, name: "a\nb".into() }.encode(),
            Err(BeaconError::InvalidNameChars)
        );
    }
}
