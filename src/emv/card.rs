use std::io;
use zeroize::Zeroizing;

const KNOWN_APPLICATIONS: [[u8; 7]; 3] = [
    [0xA0, 0, 0, 0, 0, 0x25, 0x10],
    [0xA0, 0, 0, 0, 0x04, 0x10, 0x10],
    [0xA0, 0, 0, 0, 0x03, 0x10, 0x10],
];
const CONTACT_DIRECTORY: &[u8] = b"1PAY.SYS.DDF01";
const CONTACTLESS_DIRECTORY: &[u8] = b"2PAY.SYS.DDF01";
const GET_CPLC: [u8; 5] = [0x80, 0xCA, 0x9F, 0x7F, 0];
const ICC_CERTIFICATE: u16 = 0x9F46;
const ISSUER_CERTIFICATE: u16 = 0x90;
const PAN: u16 = 0x5A;
const RECORD_TEMPLATE: u16 = 0x70;
const DIRECTORY_ENTRY: u16 = 0x61;

pub(super) trait Transport {
    fn reset(&mut self) -> io::Result<()>;
    fn transmit(&mut self, command: &[u8]) -> io::Result<Zeroizing<Vec<u8>>>;
}

pub(super) fn keyfile(card: &mut impl Transport) -> io::Result<Zeroizing<Vec<u8>>> {
    let application = application(card)?;
    card.reset()?;
    let cplc = data(card, &GET_CPLC)?
        .filter(|data| !data.is_empty())
        .ok_or_else(|| missing("card production data"))?;
    select_application(card, &application)?;

    let mut icc = Zeroizing::new(Vec::new());
    let mut issuer = Zeroizing::new(Vec::new());
    read_records(card, |record| {
        if let Some(value) = record
            .find_value(ICC_CERTIFICATE)
            .filter(|data| !data.is_empty())
        {
            icc = Zeroizing::new(value.to_vec());
        }
        if let Some(value) = record
            .find_value(ISSUER_CERTIFICATE)
            .filter(|data| !data.is_empty())
        {
            issuer = Zeroizing::new(value.to_vec());
        }
        !icc.is_empty() && !issuer.is_empty()
    })?;
    if icc.is_empty() {
        return Err(missing("ICC certificate"));
    }
    if issuer.is_empty() {
        return Err(missing("issuer certificate"));
    }
    let mut key = Zeroizing::new(Vec::with_capacity(icc.len() + issuer.len() + cplc.len()));
    key.extend_from_slice(&icc);
    key.extend_from_slice(&issuer);
    key.extend_from_slice(&cplc);
    Ok(key)
}

pub(super) fn card_label(card: &mut impl Transport) -> io::Result<String> {
    let application = application(card)?;
    card.reset()?;
    select_application(card, &application)?;
    let mut label = None;
    read_records(card, |record| {
        if let Some(pan) = record.find_value(PAN).filter(|pan| pan.len() >= 8) {
            label = Some(format!(
                "EMV card **** {:02X}{:02X}",
                pan[pan.len() - 2],
                pan[pan.len() - 1]
            ));
        }
        label.is_some()
    })?;
    label.ok_or_else(|| missing("card number"))
}

fn select_application(card: &mut impl Transport, application: &[u8]) -> io::Result<()> {
    select(card, application)?
        .map(|_| ())
        .ok_or_else(|| missing("selected application"))
}

fn application(card: &mut impl Transport) -> io::Result<Vec<u8>> {
    card.reset()?;
    for application in KNOWN_APPLICATIONS {
        if select(card, &application)?.is_some() {
            return Ok(application.to_vec());
        }
    }
    let mut applications = Vec::new();
    if let Some(directory) = select(card, CONTACT_DIRECTORY)? {
        const DIRECTORY_RECORDS: u8 = 254;
        if let Some(fci) = directory_fci(&directory)
            && fci.find(0x84).is_some()
            && let Some([sfi]) = fci.find(0xA5).and_then(|issuer| issuer.find_value(0x88))
        {
            let mut remaining = usize::from(DIRECTORY_RECORDS) * 256;
            for record in 1..=DIRECTORY_RECORDS {
                let Some(bytes) = read_record(card, *sfi, record)?.filter(|b| !b.is_empty()) else {
                    break;
                };
                remaining = remaining.checked_sub(bytes.len()).ok_or_else(|| {
                    io::Error::other("EMV application directory exceeds the short record size")
                })?;
                if let Some(entries) = Tlv::parse(&bytes).filter(|node| node.tag == RECORD_TEMPLATE)
                {
                    directory_entries(entries, &mut applications);
                }
            }
        }
    } else if let Some(directory) = select(card, CONTACTLESS_DIRECTORY)?
        && let Some(issuer) = directory_fci(&directory).and_then(|fci| fci.find(0xA5))
        && let Some(entries) = issuer.find(0xBF0C)
    {
        directory_entries(entries, &mut applications);
    }
    applications
        .into_iter()
        .min()
        .map(|(_, aid)| aid)
        .ok_or_else(|| missing("supported application"))
}

fn directory_fci(data: &[u8]) -> Option<Tlv<'_>> {
    let fci = Tlv::parse(data)?.find(0x6F)?;
    (fci.children().take(2).count() == 2).then_some(fci)
}

fn directory_entries(entries: Tlv<'_>, applications: &mut Vec<(u8, Vec<u8>)>) {
    for entry in entries.children() {
        if entry.tag == DIRECTORY_ENTRY
            && let Some([priority]) = entry.find_value(0x87)
            && let Some(aid) = entry.find_value(0x4F).filter(|aid| !aid.is_empty())
        {
            applications.push((*priority, aid.to_vec()));
        }
    }
}

fn read_records(
    card: &mut impl Transport,
    mut found: impl FnMut(Tlv<'_>) -> bool,
) -> io::Result<()> {
    for sfi in 1..=31 {
        for record in 1..=16 {
            if let Some(bytes) = read_record(card, sfi, record)?
                && let Some(entry) = Tlv::parse(&bytes)
                && found(entry)
            {
                return Ok(());
            }
        }
    }
    Ok(())
}

fn read_record(
    card: &mut impl Transport,
    sfi: u8,
    record: u8,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    data(card, &[0, 0xB2, record, (sfi << 3) | 4, 0])
}

fn select(card: &mut impl Transport, name: &[u8]) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let length = u8::try_from(name.len()).map_err(|_| missing("valid application identifier"))?;
    let mut command = vec![0, 0xA4, 4, 0, length];
    command.extend_from_slice(name);
    command.push(0);
    data(card, &command)
}

fn data(card: &mut impl Transport, command: &[u8]) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut reply = card.transmit(command)?;
    let mut status = status_word(&reply)?;
    if let [0x6C, length] = status {
        let mut corrected = command.to_vec();
        *corrected.last_mut().unwrap() = length;
        reply = card.transmit(&corrected)?;
        status = status_word(&reply)?;
    }
    if !matches!(status, [0x90, 0] | [0x61, _]) {
        return Ok(None);
    }
    if status == [0x90, 0] {
        let payload_length = reply.len() - 2;
        reply.truncate(payload_length);
        return Ok(Some(reply));
    }
    // Chained short APDUs have the same maximum data length as an extended APDU.
    const MAX_CHAIN_DATA: usize = 65_536;
    let mut assembled = Zeroizing::new(Vec::with_capacity(MAX_CHAIN_DATA));
    assembled.extend_from_slice(&reply[..reply.len() - 2]);
    for _ in 0..MAX_CHAIN_DATA / 256 {
        let [0x61, length] = status else {
            return Ok((status == [0x90, 0]).then_some(assembled));
        };
        reply = card.transmit(&[command[0], 0xC0, 0, 0, length])?;
        status = status_word(&reply)?;
        let payload = &reply[..reply.len() - 2];
        if payload.len() > MAX_CHAIN_DATA - assembled.len() {
            return Err(io::Error::other(
                "EMV card response exceeds the APDU length",
            ));
        }
        assembled.extend_from_slice(payload);
    }
    if status == [0x90, 0] {
        Ok(Some(assembled))
    } else {
        Err(io::Error::other(
            "EMV card did not complete its APDU response",
        ))
    }
}

fn status_word(reply: &[u8]) -> io::Result<[u8; 2]> {
    reply
        .last_chunk()
        .copied()
        .ok_or_else(|| io::Error::other("Incomplete EMV card response"))
}

fn missing(field: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("EMV {field} not found."))
}

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u16,
    value: &'a [u8],
    constructed: bool,
}

impl<'a> Tlv<'a> {
    fn read(bytes: &mut &'a [u8]) -> Option<Self> {
        let (&first, rest) = bytes.split_first()?;
        let (tag, rest) = if first & 0x1F == 0x1F {
            let (&second, rest) = rest.split_first()?;
            if second & 0x80 != 0 {
                return None;
            }
            (u16::from_be_bytes([first, second]), rest)
        } else {
            (u16::from(first), rest)
        };
        let (&length, rest) = rest.split_first()?;
        let (length, rest) = if length < 128 {
            (usize::from(length), rest)
        } else {
            let count = usize::from(length & 0x7F);
            if count == 0 {
                return None;
            }
            let (encoded, rest) = rest.split_at_checked(count)?;
            let length = encoded.iter().try_fold(0u16, |length, &byte| {
                length.checked_mul(256)?.checked_add(u16::from(byte))
            })?;
            (usize::from(length), rest)
        };
        let (value, rest) = rest.split_at_checked(length)?;
        *bytes = rest;
        Some(Self {
            tag,
            value,
            constructed: first & 0x20 != 0,
        })
    }

    fn parse(mut bytes: &'a [u8]) -> Option<Self> {
        let root = Self::read(&mut bytes)?;
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.constructed {
                let mut children = node.value;
                while !children.is_empty() {
                    let child = Self::read(&mut children)?;
                    if child.constructed {
                        pending.push(child);
                    }
                }
            }
        }
        Some(root)
    }

    fn children(self) -> impl Iterator<Item = Self> {
        let mut bytes = if self.constructed { self.value } else { &[] };
        std::iter::from_fn(move || Self::read(&mut bytes))
    }

    fn find(self, wanted: u16) -> Option<Self> {
        let mut pending = vec![self];
        while let Some(node) = pending.pop() {
            if node.tag == wanted {
                return Some(node);
            }
            let first_child = pending.len();
            pending.extend(node.children());
            pending[first_child..].reverse();
        }
        None
    }

    fn find_value(self, wanted: u16) -> Option<&'a [u8]> {
        self.find(wanted).map(|node| node.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct MockCard {
        exchanges: VecDeque<(Vec<u8>, Vec<u8>)>,
        reset_count: usize,
    }

    impl MockCard {
        fn exchange(&mut self, command: &[u8], reply: &[u8]) {
            self.exchanges.push_back((command.to_vec(), reply.to_vec()));
        }

        fn select(&mut self, name: &[u8], response: &[u8]) {
            let mut command = vec![0, 0xA4, 4, 0, name.len() as u8];
            command.extend_from_slice(name);
            command.push(0);
            self.exchange(&command, response);
        }
    }

    impl Transport for MockCard {
        fn reset(&mut self) -> io::Result<()> {
            self.reset_count += 1;
            Ok(())
        }

        fn transmit(&mut self, command: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
            let (expected, reply) = self.exchanges.pop_front().expect("unexpected APDU");
            assert_eq!(command, expected);
            Ok(Zeroizing::new(reply))
        }
    }

    #[test]
    fn virtual_keyfile_contains_icc_issuer_and_unmodified_cplc() {
        let mut card = MockCard::default();
        let aid = [0xA0, 0, 0, 0, 0x04, 0x10, 0x10];
        card.select(&[0xA0, 0, 0, 0, 0, 0x25, 0x10], &[0x6A, 0x82]);
        card.select(&aid, &[0x90, 0]);
        card.exchange(&[0x80, 0xCA, 0x9F, 0x7F, 0], &[0x6C, 5]);
        card.exchange(&[0x80, 0xCA, 0x9F, 0x7F, 5], &[0x9F, 0x7F, 2, 0x61, 2]);
        card.exchange(&[0x80, 0xC0, 0, 0, 2], &[0xE0, 0xE1, 0x90, 0]);
        card.select(&aid, &[0x90, 0]);
        card.exchange(
            &[0, 0xB2, 1, 12, 0],
            &[0x70, 4, 0x90, 2, 0xB1, 0xB2, 0x90, 0],
        );
        card.exchange(
            &[0, 0xB2, 2, 12, 0],
            &[0x70, 0, 0x9F, 0x46, 1, 0xFF, 0x90, 0],
        );
        card.exchange(
            &[0, 0xB2, 3, 12, 0],
            &[0x70, 5, 0x9F, 0x46, 1, 0xFF, 0x9F, 0x90, 0],
        );
        card.exchange(
            &[0, 0xB2, 4, 12, 0],
            &[0x70, 4, 0x9F, 0x46, 1, 0xA1, 0x90, 0],
        );
        let result = keyfile(&mut card).unwrap();
        assert_eq!(&result[..], &[0xA1, 0xB1, 0xB2, 0x9F, 0x7F, 2, 0xE0, 0xE1]);
        assert_eq!(card.reset_count, 2);
        assert!(card.exchanges.is_empty());
    }

    #[test]
    fn contactless_directory_uses_reference_priority_and_returns_only_the_suffix() {
        let mut card = MockCard::default();
        for aid in KNOWN_APPLICATIONS {
            card.select(&aid, &[0x6A, 0x82]);
        }
        card.select(b"1PAY.SYS.DDF01", &[0x6A, 0x82]);
        card.select(
            b"2PAY.SYS.DDF01",
            &[
                0x6F, 24, 0x84, 1, 0x24, 0xA5, 19, 0xBF, 0x0C, 16, 0x61, 6, 0x4F, 1, 0x44, 0x87, 1,
                2, 0x61, 6, 0x4F, 1, 0x55, 0x87, 1, 1, 0x90, 0,
            ],
        );
        card.select(&[0x55], &[0x90, 0]);
        card.exchange(
            &[0, 0xB2, 1, 12, 0],
            &[
                0x70, 11, 0x5A, 9, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x98, 0x7F, 0x90, 0,
            ],
        );
        assert_eq!(card_label(&mut card).unwrap(), "EMV card **** 987F");
        assert!(card.exchanges.is_empty());
    }

    #[test]
    fn contact_directory_reads_records_before_selecting_the_application() {
        let mut card = MockCard::default();
        for aid in KNOWN_APPLICATIONS {
            card.select(&aid, &[0x6A, 0x82]);
        }
        card.select(
            b"1PAY.SYS.DDF01",
            &[0x6F, 8, 0x84, 1, 1, 0xA5, 3, 0x88, 1, 2, 0x90, 0],
        );
        card.exchange(
            &[0, 0xB2, 1, 20, 0],
            &[0x70, 8, 0x61, 6, 0x4F, 1, 0x55, 0x87, 1, 1, 0x90, 0],
        );
        card.exchange(&[0, 0xB2, 2, 20, 0], &[0x6A, 0x83]);
        assert_eq!(application(&mut card).unwrap(), vec![0x55]);
        assert!(card.exchanges.is_empty());
    }
}
