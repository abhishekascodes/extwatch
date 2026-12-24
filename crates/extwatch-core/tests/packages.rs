use extwatch_core::crx::read_extension_archive;
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

fn fixture_zip(method: CompressionMethod) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(method);
    writer.start_file("manifest.json", opts).unwrap();
    writer
        .write_all(include_bytes!(
            "../../../tests/fixtures/benign_ext/manifest.json"
        ))
        .unwrap();
    writer.start_file("scripts/content.js", opts).unwrap();
    writer
        .write_all(include_bytes!(
            "../../../tests/fixtures/benign_ext/content.js"
        ))
        .unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn stored_and_deflated_packages_preserve_the_same_files() {
    let stored = read_extension_archive(&fixture_zip(CompressionMethod::Stored)).unwrap();
    let deflated = read_extension_archive(&fixture_zip(CompressionMethod::Deflated)).unwrap();
    assert_eq!(stored.files.len(), 2);
    assert_eq!(stored.files, deflated.files);
    assert_eq!(deflated.crx_version, None);
    assert!(deflated.findings.is_empty());
    assert_eq!(
        deflated.files["scripts/content.js"],
        include_bytes!("../../../tests/fixtures/benign_ext/content.js").as_slice()
    );
}

#[test]
fn crx3_wrapper_preserves_the_zip_payload() {
    let zip = fixture_zip(CompressionMethod::Deflated);
    // A synthetic empty protobuf header exercises container parsing only.
    let mut crx = b"Cr24".to_vec();
    crx.extend_from_slice(&3_u32.to_le_bytes());
    crx.extend_from_slice(&0_u32.to_le_bytes());
    crx.extend_from_slice(&zip);
    let parsed = read_extension_archive(&crx).unwrap();
    assert_eq!(parsed.crx_version, Some(3));
    assert_eq!(parsed.files, read_extension_archive(&zip).unwrap().files);
}
