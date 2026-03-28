import std.io;

struct Pattern
{
    u32 magic;
    char magic_str[4] @ 0x00;
    u32 version;
    u64 block;
    char cpu_id[block + 1];
    padding[7];
    char bios_id[block + 21];
    padding[7];
    char serial_id[];
};

Pattern pattern @ 0x00;

std::print("Magic: 0x{:08X} {}", pattern.magic, pattern.magic_str);
std::print("Version: {}", pattern.version);
std::print("Header Padding: {}", pattern.block);
std::print("CPU: {}", pattern.cpu_id);
std::print("BIOS: {}", pattern.bios_id);
std::print("Disk: {}", pattern.serial_id);