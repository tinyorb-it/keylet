//! The 64-entry SAS emoji table from the Matrix specification
//! (`data-definitions/sas-emoji.json`, indices 0 to 63), emoji and English description.

/// One SAS symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SasEmoji {
    /// The emoji (as in the Matrix table, including any variation selector).
    pub emoji: &'static str,
    /// Its English description.
    pub description: &'static str,
}

const fn e(emoji: &'static str, description: &'static str) -> SasEmoji {
    SasEmoji { emoji, description }
}

/// The Matrix SAS emoji table, index = 6-bit value.
pub const SAS_EMOJI: [SasEmoji; 64] = [
    e("🐶", "Dog"),
    e("🐱", "Cat"),
    e("🦁", "Lion"),
    e("🐎", "Horse"),
    e("🦄", "Unicorn"),
    e("🐷", "Pig"),
    e("🐘", "Elephant"),
    e("🐰", "Rabbit"),
    e("🐼", "Panda"),
    e("🐓", "Rooster"),
    e("🐧", "Penguin"),
    e("🐢", "Turtle"),
    e("🐟", "Fish"),
    e("🐙", "Octopus"),
    e("🦋", "Butterfly"),
    e("🌷", "Flower"),
    e("🌳", "Tree"),
    e("🌵", "Cactus"),
    e("🍄", "Mushroom"),
    e("🌏", "Globe"),
    e("🌙", "Moon"),
    e("☁️", "Cloud"),
    e("🔥", "Fire"),
    e("🍌", "Banana"),
    e("🍎", "Apple"),
    e("🍓", "Strawberry"),
    e("🌽", "Corn"),
    e("🍕", "Pizza"),
    e("🎂", "Cake"),
    e("❤️", "Heart"),
    e("😀", "Smiley"),
    e("🤖", "Robot"),
    e("🎩", "Hat"),
    e("👓", "Glasses"),
    e("🔧", "Spanner"),
    e("🎅", "Santa"),
    e("👍", "Thumbs Up"),
    e("☂️", "Umbrella"),
    e("⌛", "Hourglass"),
    e("⏰", "Clock"),
    e("🎁", "Gift"),
    e("💡", "Light Bulb"),
    e("📕", "Book"),
    e("✏️", "Pencil"),
    e("📎", "Paperclip"),
    e("✂️", "Scissors"),
    e("🔒", "Lock"),
    e("🔑", "Key"),
    e("🔨", "Hammer"),
    e("☎️", "Telephone"),
    e("🏁", "Flag"),
    e("🚂", "Train"),
    e("🚲", "Bicycle"),
    e("✈️", "Aeroplane"),
    e("🚀", "Rocket"),
    e("🏆", "Trophy"),
    e("⚽", "Ball"),
    e("🎸", "Guitar"),
    e("🎺", "Trumpet"),
    e("🔔", "Bell"),
    e("⚓", "Anchor"),
    e("🎧", "Headphones"),
    e("📁", "Folder"),
    e("📌", "Pin"),
];
