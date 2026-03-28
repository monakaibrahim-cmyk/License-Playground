import std.io;

struct Pattern
{
    u32 magic;
    char magic_str[4] @ 0x00;
    u32 version;
    u64 block;
    char reg_date[block];
    padding[8];
    char expire_date[block];
    padding[8];
    char license_string[];
};

Pattern pattern @ 0x00;

std::print("Magic: 0x{:08X} {}", pattern.magic, pattern.magic_str);
std::print("Version: {}", pattern.version);
std::print("Header Padding: {}", pattern.block);
std::print("Register Date: {}", pattern.reg_date);
std::print("Expiry Date: {}", pattern.expire_date);
std::print("License Key: {}", pattern.license_string);