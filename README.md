# Defender Quarantine Extractor Plugin for THOR

This THOR plugin automatically detects and extracts quarantined files from Microsoft Defender and feeds the decrypted payload into THOR for scanning.

## How it Works

1. **YARA Matching**  
   - Registers a YARA rule (`defender_quarantine`) on `TypeMeta` objects to catch raw blobs whose first bytes match the Defender quarantine signature (`0x0B AD 00`).

2. **Path Filtering**  
   - In the hook, inspects the scanned file’s path (normalized to forward-slashes and lowercase) and only proceeds if it contains `programdata/microsoft/windows defender/quarantine`.

3. **Decryption & Stripping**  
   - Reads the entire encrypted blob into memory (`readAll`).  
   - Decrypts *in-place* using Go’s optimized `crypto/rc4` implementation with the 256-byte static key from `mpengine.dll`.  
   - Parses the 32-bit metadata length at offset `8`, adds the `0x28`-byte header size, and slices off header + metadata.

4. **Rescan Payload**  
   - Calls `ScanFile` on THOR with the stripped payload under the tag `DEFENDER_QUARANTINE`, triggering all standard deep scans (YARA).

## Installation

Download `plugin.zip` from the [latest release](https://github.com/thor-plugins/defender-quarantine/releases/latest) and place it in THOR’s `plugins/` directory. The plugin requires THOR 11.

To build the ZIP yourself instead, package the plugin source and metadata:

```bash
zip -j defenderquarantine.zip defender_quarantine.go metadata.yml
```

Then run THOR as usual; you should see:
```
INFO  Defender quarantine plugin initialised
```

## Configuration

- No external dependencies beyond the standard library and ThorPlugin APIs.  
- The YARA rule tag is `defender_quarantine`.  
- The plugin only triggers on files in the Defender quarantine path.

## Performance Considerations

- Uses an in-place decrypt to avoid extra allocations.  
- Limits decryption to blobs matching the YARA header signature and the quarantine path.  
- Payload slices are scanned immediately without copying the metadata header.

## License

MIT License. Feel free to fork and adapt for your environment.
