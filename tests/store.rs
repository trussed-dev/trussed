use littlefs2_core::{path, DynFilesystem, Path, PathBuf};
use trussed::{
    store::{self, Store as _},
    virt::StoreConfig,
};
use trussed_core::types::Location;

const LOCATIONS: [Location; 3] = [Location::Internal, Location::External, Location::Volatile];
const KEY: &Path = path!("client/sec/key");
const DATA: &[u8] = &[1; 1000];

/// Fills the filesystem until only the given number of blocks is available.
fn fill(fs: &dyn DynFilesystem, available_blocks: usize) {
    let mut i = 0;
    while fs.available_blocks().unwrap() > available_blocks {
        let path = PathBuf::try_from(format!("filler{i}").as_str()).unwrap();
        fs.write(&path, &[0; 400]).unwrap();
        i += 1;
    }
}

#[test]
fn failed_store_does_not_leak_file() {
    for location in LOCATIONS {
        StoreConfig::ram().with_store(|store| {
            let fs = store.fs(location);
            // enough for the two directories (two blocks each) but not for the data (two blocks)
            fill(fs, 5);

            for _ in 0..3 {
                store::store(&store, location, KEY, DATA).unwrap_err();
                assert!(!fs.exists(KEY), "{location:?}");
                // empty directories are only removed from the volatile filesystem
                if location == Location::Volatile {
                    assert!(!fs.exists(path!("client")));
                }
            }

            fs.remove(path!("filler0")).unwrap();
            fs.remove(path!("filler1")).unwrap();
            store::store(&store, location, KEY, DATA).unwrap();
            let data = store::read::<1024>(&store, location, KEY).unwrap();
            assert_eq!(data.as_slice(), DATA);
        });
    }
}

#[test]
fn failed_store_keeps_existing_file() {
    for location in LOCATIONS {
        StoreConfig::ram().with_store(|store| {
            let fs = store.fs(location);
            store::store(&store, location, KEY, b"old").unwrap();
            fill(fs, 1);

            store::store(&store, location, KEY, DATA).unwrap_err();
            let data = store::read::<1024>(&store, location, KEY).unwrap();
            assert_eq!(data.as_slice(), b"old");
        });
    }
}
