use easysave3::{EasySave3File, EncryptionType};

static PASSWORD: &str = "Why would you want to cheat?... :o It's no fun. :') :'D";

fn main() -> anyhow::Result<()> {
    let save_file = EasySave3File::from_path(
        "REPO_SAVE_2025_03_21_19_10_48.es3",
        Some(PASSWORD),
        EncryptionType::AES,
    )?;

    let str = str::from_utf8(save_file.data())?;
    println!("{}", str);

    Ok(())
}
