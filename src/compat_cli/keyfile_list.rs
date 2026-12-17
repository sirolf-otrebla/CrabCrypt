use std::convert::Infallible;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Clone, Debug, Default)]
pub(super) struct TextKeyfiles(Vec<PathBuf>);

impl TextKeyfiles {
    pub(super) fn append_path(&mut self, path: PathBuf) {
        self.0.push(path);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &PathBuf> {
        self.0.iter()
    }

    #[cfg(target_os = "macos")]
    fn parse_argument(value: &str) -> Self {
        let mut fields = value.split(',').peekable();
        let mut name = fields.next().unwrap().to_owned();
        let mut paths = Self::default();
        let mut continues_name = false;
        while let Some(field) = fields.next() {
            match (continues_name, field) {
                (_, "") if fields.peek().is_none() => break,
                (false, "") => {
                    name.push(',');
                    continues_name = true;
                }
                (true, "") => match fields.next() {
                    Some("") if fields.peek().is_some() => name.push(','),
                    Some("") | None => break,
                    Some(next) => {
                        // VeraCrypt keeps joining fields after starting a pathname here.
                        paths.append_path(std::mem::replace(&mut name, next.to_owned()).into());
                    }
                },
                (true, next) => {
                    name.push_str(next);
                    continues_name = false;
                }
                (false, next) => {
                    if !name.is_empty() {
                        paths.append_path(std::mem::take(&mut name).into());
                    }
                    name.push_str(next);
                }
            }
        }
        if !name.is_empty() {
            paths.append_path(name.into());
        }
        paths
    }

    #[cfg(not(target_os = "macos"))]
    fn parse_argument(value: &str) -> Self {
        let mut paths = Self::default();
        let mut name = String::new();
        let mut chars = value.chars().peekable();
        while let Some(c) = chars.next() {
            if c != ',' {
                name.push(c);
            } else if chars.next_if_eq(&',').is_some() {
                name.push(',');
            } else if !name.is_empty() {
                paths.append_path(std::mem::take(&mut name).into());
            }
        }
        if !name.is_empty() {
            paths.append_path(name.into());
        }
        paths
    }
}

impl FromStr for TextKeyfiles {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse_argument(value))
    }
}
