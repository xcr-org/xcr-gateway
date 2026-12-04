use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};

use xcr_sdk::PayChanVoucher;
use xcr_types::Hash32;

use super::{
    MAX_KNOWN_CHANNELS, MAX_PENDING_SETTLEMENTS, MAX_QUEUED_INCOME, OpenChannel, StreamIncome,
};

pub(super) struct StreamStore {
    dir: Option<PathBuf>,
}

impl StreamStore {
    pub(super) fn new(dir: Option<PathBuf>) -> Self {
        Self { dir }
    }

    pub(super) fn load(
        &self,
    ) -> (
        BTreeMap<Hash32, PayChanVoucher>,
        BTreeMap<Hash32, OpenChannel>,
        VecDeque<StreamIncome>,
    ) {
        let mut pending = BTreeMap::new();
        let mut open_channels = BTreeMap::new();
        let mut income = VecDeque::new();
        if let Some(dir) = &self.dir
            && let Ok(entries) = std::fs::read_dir(dir)
        {
            let most = MAX_PENDING_SETTLEMENTS + MAX_KNOWN_CHANNELS + MAX_QUEUED_INCOME;
            for entry in entries.flatten().take(most * 2) {
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                if name.ends_with(".voucher") {
                    if let Some(v) = PayChanVoucher::from_uri(&text)
                        && pending.len() < MAX_PENDING_SETTLEMENTS
                    {
                        pending.insert(v.channel_id, v);
                    }
                } else if let Some(hex) = name.strip_suffix(".channel") {
                    if let Some(id) = xcr_sdk::hex_decode_array::<32>(hex).map(Hash32)
                        && let Some(ch) = OpenChannel::from_line(&text)
                        && open_channels.len() < MAX_KNOWN_CHANNELS
                    {
                        open_channels.insert(id, ch);
                    }
                } else if let Some(paid) = StreamIncome::from_file(&name, &text)
                    && income.len() < MAX_QUEUED_INCOME
                {
                    income.push_back(paid);
                }
            }
        }
        (pending, open_channels, income)
    }

    pub(super) fn write_voucher(&self, voucher: &PayChanVoucher) -> io::Result<()> {
        match self.path(&format!("{}.voucher", voucher.channel_id.to_hex())) {
            Some(path) => Self::write_file(&path, &voucher.to_uri()),
            None => Ok(()),
        }
    }

    pub(super) fn write_channel(&self, channel_id: &Hash32, line: &str) {
        if let Some(path) = self.path(&format!("{}.channel", channel_id.to_hex())) {
            let _ = Self::write_file(&path, line);
        }
    }

    pub(super) fn remove_channel(&self, channel_id: &Hash32) {
        self.remove_file(&format!("{}.channel", channel_id.to_hex()));
    }

    pub(super) fn write_income(&self, income: &StreamIncome) {
        if let Some(path) = self.path(&income.file_name()) {
            let line = format!("{} {}", income.amount.bits(), income.resource);
            let _ = Self::write_file(&path, &line);
        }
    }

    pub(super) fn remove_income(&self, income: &StreamIncome) {
        self.remove_file(&income.file_name());
    }

    pub(super) fn remove_voucher(&self, channel_id: &Hash32) {
        self.remove_file(&format!("{}.voucher", channel_id.to_hex()));
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        self.dir.as_ref().map(|dir| dir.join(name))
    }

    fn remove_file(&self, name: &str) {
        if let Some(path) = self.path(name) {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Writes `text` to `path` whole, or not at all.
    fn write_file(path: &Path, text: &str) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path)
    }
}
