use super::{disk_changed as changed, diskutil_plist};
use plist::{Dictionary, Value};
use std::io;

pub(crate) fn container_for_store<'a>(
    info: &'a Dictionary,
    store: &str,
) -> io::Result<Option<&'a str>> {
    let Some(reference) = info.get("APFSContainerReference") else {
        return Ok(None);
    };
    let container = reference.as_string().ok_or_else(changed)?;
    let tree = diskutil_plist(&["apfs", "list", "-plist", container])?;
    check_association(&tree, container, store)?;
    Ok(Some(container))
}

fn check_association(tree: &Dictionary, container: &str, store: &str) -> io::Result<()> {
    let containers = tree
        .get("Containers")
        .and_then(Value::as_array)
        .ok_or_else(changed)?;
    let [entry] = containers.as_slice() else {
        return Err(changed());
    };
    let entry = entry.as_dictionary().ok_or_else(changed)?;
    if entry.get("ContainerReference").and_then(Value::as_string) != Some(container) {
        return Err(changed());
    }
    let stores = entry
        .get("PhysicalStores")
        .and_then(Value::as_array)
        .ok_or_else(changed)?;
    if stores.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "This APFS container spans multiple physical stores. Continuing would also affect another store.",
        ));
    }
    let device = stores
        .first()
        .and_then(Value::as_dictionary)
        .and_then(|s| s.get("DeviceIdentifier"))
        .and_then(Value::as_string);
    if device != Some(store) {
        return Err(changed());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_container_backed_solely_by_the_selected_store_can_be_unmounted() {
        let container = |stores: &[&str]| {
            let mut entry = Dictionary::new();
            entry.insert("ContainerReference".into(), "disk20".into());
            entry.insert(
                "PhysicalStores".into(),
                Value::Array(
                    stores
                        .iter()
                        .map(|s| {
                            let mut store = Dictionary::new();
                            store.insert("DeviceIdentifier".into(), (*s).into());
                            Value::Dictionary(store)
                        })
                        .collect(),
                ),
            );
            let mut result = Dictionary::new();
            result.insert(
                "Containers".into(),
                Value::Array(vec![Value::Dictionary(entry)]),
            );
            result
        };
        let tree = container(&["disk12s1"]);
        check_association(&tree, "disk20", "disk12s1").unwrap();
        assert!(check_association(&tree, "disk21", "disk12s1").is_err());
        assert!(check_association(&tree, "disk20", "disk12s2").is_err());
        assert!(
            check_association(&container(&["disk12s1", "disk30s1"]), "disk20", "disk12s1")
                .unwrap_err()
                .to_string()
                .contains("multiple physical stores")
        );
    }
}
