use std::net::Ipv4Addr;

mod layout {
    include!(concat!(env!("OUT_DIR"), "/darwin_tcp.rs"));
}

pub(super) fn has_uid(server: u16, client: u16, owner: libc::uid_t) -> bool {
    let table = c"net.inet.tcp.pcblist64";
    let mut length = 0;
    // The first call obtains the capacity. The second reports the exact initialized byte count.
    unsafe {
        if libc::sysctlbyname(
            table.as_ptr(),
            std::ptr::null_mut(),
            &mut length,
            std::ptr::null_mut(),
            0,
        ) != 0
        {
            return false;
        }
    }
    let mut records = vec![0u8; length];
    if unsafe {
        libc::sysctlbyname(
            table.as_ptr(),
            records.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return false;
    }
    records
        .get(..length)
        .is_some_and(|table| contains_peer(table, server, client, owner))
}

fn contains_peer(mut records: &[u8], server: u16, client: u16, owner: libc::uid_t) -> bool {
    while let Some(header) = records.first_chunk::<4>() {
        let length = u32::from_ne_bytes(*header) as usize;
        if length < header.len() {
            return false;
        }
        let Some((record, tail)) = records.split_at_checked(length) else {
            return false;
        };
        if length == layout::RECORD_SIZE
            && field(record, layout::STATE, layout::ESTABLISHED.to_ne_bytes())
            && field(record, layout::FAMILY, libc::AF_INET.to_ne_bytes())
            && field(record, layout::LOCAL_ADDRESS, Ipv4Addr::LOCALHOST.octets())
            && field(record, layout::REMOTE_ADDRESS, Ipv4Addr::LOCALHOST.octets())
            && field(record, layout::LOCAL_PORT, client.to_be_bytes())
            && field(record, layout::REMOTE_PORT, server.to_be_bytes())
            && field(record, layout::UID, owner.to_ne_bytes())
        {
            return true;
        }
        records = tail;
    }
    false
}

fn field<const N: usize>(record: &[u8], offset: usize, expected: [u8; N]) -> bool {
    record.get(offset..offset + N) == Some(&expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_the_client_uid_even_when_the_server_has_the_requested_uid() {
        fn socket(local: u16, remote: u16, uid: libc::uid_t) -> Vec<u8> {
            let mut record = vec![0; layout::RECORD_SIZE];
            let mut set = |offset: usize, bytes: &[u8]| {
                record[offset..offset + bytes.len()].copy_from_slice(bytes);
            };
            set(0, &(layout::RECORD_SIZE as u32).to_ne_bytes());
            set(layout::STATE, &layout::ESTABLISHED.to_ne_bytes());
            set(layout::FAMILY, &libc::AF_INET.to_ne_bytes());
            set(layout::LOCAL_ADDRESS, &Ipv4Addr::LOCALHOST.octets());
            set(layout::REMOTE_ADDRESS, &Ipv4Addr::LOCALHOST.octets());
            set(layout::LOCAL_PORT, &local.to_be_bytes());
            set(layout::REMOTE_PORT, &remote.to_be_bytes());
            set(layout::UID, &uid.to_ne_bytes());
            record
        }
        let table = [socket(1025, 1026, 501), socket(1026, 1025, 502)].concat();
        assert!(!contains_peer(&table, 1025, 1026, 501));
        assert!(contains_peer(&table, 1025, 1026, 502));
    }

    #[test]
    fn rejects_truncated_or_unrecognized_tcp_records() {
        let bytes = [0; 64];
        assert!(!contains_peer(&bytes, 1025, 1026, 0));
        let oversized = ((bytes.len() + 1) as u32).to_ne_bytes();
        assert!(!contains_peer(&oversized, 1025, 1026, 0));
        let mut truncated = (layout::RECORD_SIZE as u32).to_ne_bytes().to_vec();
        truncated.resize(layout::RECORD_SIZE - 1, 0);
        assert!(!contains_peer(&truncated, 1025, 1026, 0));
    }
}
