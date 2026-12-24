pub mod audit;
pub mod generator;
pub mod words_en;
pub mod words_ro;

/// Lower case and without Romanian diacritics, so "sotie" finds "Soție".
pub fn fold(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .map(|c| match c {
            'ă' | 'â' => 'a',
            'î' => 'i',
            'ș' | 'ş' => 's',
            'ț' | 'ţ' => 't',
            c => c,
        })
        .collect()
}
