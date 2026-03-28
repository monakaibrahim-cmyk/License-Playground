#include <Windows.h>
#include <bcrypt.h>
#include <atomic>
#include <chrono>
#include <fcntl.h>
#include <format>
#include <io.h>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <thread>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

enum class TASKS_STATUS
{
    RUNNING,
    SUCCESS,
    FAILED
};

struct PC_INFO
{
    uint32_t magic;
    uint32_t version;
    std::string cpu_id;
    std::string bios_id;
    std::string serial_id;
};

struct LICENSE_INFO
{
    uint32_t magic;
    uint32_t version;
    std::string reg_date;
    std::string expire_date;
    std::string license_string;
};

PC_INFO info = {};
LICENSE_INFO license = {};

int expire_days = 30;

void spinner(const std::atomic<TASKS_STATUS>& flag, const std::string& message, const std::string& success_message, const std::string& failed_message)
{
    const std::vector<std::string> frames =
    {
        "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"
    };

    int i = 0;

    while (flag == TASKS_STATUS::RUNNING)
    {
        std::string dots((i / 4) % 4, '.');
        std::string padding(3 - dots.size(), ' ');
        std::cout << "\r" << "\033[33m" << frames[i % frames.size()] << "\033[0m" << " " << message << dots << padding << std::flush;
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        i++;
    }

    if (flag == TASKS_STATUS::SUCCESS)
    {
        std::cout << "\r\033[K" << "[\033[32m✓\033[0m] " << success_message << std::endl;
    }
    else
    {
        std::cout << "\r\033[K" << "[\033[31mX\033[0m] " << failed_message << std::endl;
    }
}

template<typename Function>
void run(const std::string& message, const std::string& success_message, const std::string& failed_message, Function&& task)
{
    std::atomic<TASKS_STATUS> status{ TASKS_STATUS::RUNNING };
    std::string err_details = "";
    std::thread thread(spinner, std::ref(status), message, success_message, failed_message);

    try
    {
        std::forward<Function>(task)();
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
        status = TASKS_STATUS::SUCCESS;
    }
    catch (const std::exception& e)
    {
        err_details = e.what();
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
        status = TASKS_STATUS::FAILED;
    }
    catch (...)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
        status = TASKS_STATUS::FAILED;
    }

    if (thread.joinable())
    {
        thread.join();
    }

    if (status == TASKS_STATUS::FAILED && !err_details.empty())
    {
        std::cout << "\033[31m>> Details: " << err_details << "\033[0m" << std::endl;
    }
}

std::string date(std::chrono::system_clock::time_point time)
{
    return std::format("{:%Y-%m-%d}", time);
}

std::string calculate(const PC_INFO& p)
{
    std::string secret = p.cpu_id + p.bios_id + p.serial_id;
    BCRYPT_ALG_HANDLE aHandle = NULL;
    BCRYPT_HASH_HANDLE hHandle = NULL;
    DWORD hash = 0, data = 0;
    std::string resource = "";
    NTSTATUS status;

    if (BCryptOpenAlgorithmProvider(&aHandle, BCRYPT_SHA256_ALGORITHM, NULL, 0) >= 0)
    {
        status = BCryptGetProperty(aHandle, BCRYPT_HASH_LENGTH, (PBYTE)&hash, sizeof(DWORD), &data, 0);

        if (status < 0)
        {
            throw std::runtime_error("BCryptGetProperty failed");
        }
        
        std::vector<BYTE> value(hash);

        if (BCryptCreateHash(aHandle, &hHandle, NULL, 0, NULL, 0, 0) >= 0)
        {
            status = BCryptHashData(hHandle, (PBYTE)secret.c_str(), (ULONG)secret.length(), 0);

            if (status < 0)
            {
                throw std::runtime_error("BCryptHashData failed");
            }

            status = BCryptFinishHash(hHandle, value.data(), hash, 0);

            if (status < 0)
            {
                throw std::runtime_error("BCryptFinishHash failed");
            }

            std::stringstream stream;

            for (BYTE byte : value)
            {
                stream << std::hex << std::setw(2) << std::setfill('0') << (int)byte;
            }

            resource = stream.str();
        }
    }

    if (hHandle)
    {
        BCryptDestroyHash(hHandle);
    }

    if (aHandle)
    {
        BCryptCloseAlgorithmProvider(aHandle, 0);
    }

    return resource;
}

void generate()
{
    info.magic = 0x52434553;
    info.version = 1;

    auto now = std::chrono::system_clock::now();
    auto expiry = now + std::chrono::days(expire_days);

    license.magic = info.magic;
    license.version = info.version;
    license.reg_date = date(now);
    license.expire_date = date(expiry);
    license.license_string = calculate(info);
}

void load()
{
    HANDLE hFile = CreateFileW(
        L"Hardware.dat",
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE)
    {
        DWORD error = GetLastError();

        LPSTR buffer = nullptr;

        FormatMessageA(
            FORMAT_MESSAGE_ALLOCATE_BUFFER |
            FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
            NULL,
            error,
            MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
            (LPSTR)&buffer,
            0,
            NULL
        );

        std::string msg = buffer ? buffer : "Unknown Error";
        LocalFree(buffer);

        throw std::runtime_error("Error: " + std::to_string(error) + ": " + msg);
    }

    try
    {
        DWORD read;

        if (!ReadFile(hFile, &info.magic, sizeof(info.magic), &read, NULL))
        {
            throw std::runtime_error("Unable to Read magic block from 'Hardware.dat' File.");
        }

        if (!ReadFile(hFile, &info.version, sizeof(info.version), &read, NULL))
        {
            throw std::runtime_error("Unable to Read version block from 'Hardware.dat' File.");
        }

        if (info.magic != 0x52434553)
        {
            throw std::runtime_error("Invalid configuration file format (Magic Mismatch)");
        }

        if (info.version != 1)
        {
            throw std::runtime_error("Unsupported config version");
        }

        auto reads = [&](std::string& string)
        {
            size_t length = 0;

            if (!ReadFile(hFile, &length, sizeof(length), &read, NULL))
            {
                throw std::runtime_error("Unable to read length block from 'Hardware.dat' File.");
            }

            string.resize(length);

            if (length > 0)
            {
                if (!ReadFile(hFile, &string[0], (DWORD)length, &read, NULL))
                {
                    throw std::runtime_error("Unable to read data block from 'Hardware.dat' File.");
                }
            }
        };

        reads(info.cpu_id);
        reads(info.bios_id);
        reads(info.serial_id);

        CloseHandle(hFile);
    }
    catch (const std::exception& e)
    {
        std::cerr << e.what() << std::endl;
        return;
    }
}

void save(const LICENSE_INFO& l)
{
    HANDLE hFile = CreateFileW(
        L"License.dat",
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE)
    {
        DWORD error = GetLastError();

        LPSTR buffer = nullptr;

        FormatMessageA(
            FORMAT_MESSAGE_ALLOCATE_BUFFER |
            FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
            NULL,
            error,
            MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
            (LPSTR)&buffer,
            0,
            NULL
        );

        std::string msg = buffer ? buffer : "Unknown Error";
        LocalFree(buffer);

        throw std::runtime_error("Error: " + std::to_string(error) + ": " + msg);
    }

    try
    {
        DWORD written;

        if (!WriteFile(hFile, &l.magic, sizeof(l.magic), &written, NULL))
        {
            throw std::runtime_error("Unable to Write magic data to 'License.dat'.");
        }

        if (!WriteFile(hFile, &l.version, sizeof(l.version), &written, NULL))
        {
            throw std::runtime_error("Unable to Write version data to 'License.dat'.");
        }

        auto write = [&](const std::string& string)
        {
            size_t length = string.length();
                
            if (!WriteFile(hFile, &length, sizeof(length), &written, NULL))
            {
                throw std::runtime_error("Unable to Write size to 'License.dat'.");
            }

            if (!WriteFile(hFile, string.c_str(), (DWORD)length, &written, NULL))
            {
                throw std::runtime_error("Unable to Write data to 'License.dat'.");
            }
        };

        write(l.reg_date);
        write(l.expire_date);
        write(l.license_string);

        BYTE block = 0x00;

        if (!WriteFile(hFile, &block, 1, &written, NULL))
        {
            throw std::runtime_error("Failed to write trailing padding block.");
        }

        CloseHandle(hFile);
    }
    catch (const std::exception& e)
    {
        std::cerr << e.what() << std::endl;
        return;
    }
}

int main(int, char**)
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    setvbuf(stdout, nullptr, _IOFBF, 1000);

    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode;
    GetConsoleMode(hStdin, &mode);
    SetConsoleMode(hStdin, 0);
    FlushConsoleInputBuffer(hStdin);

    CONSOLE_CURSOR_INFO ci;
    ci.bVisible = FALSE;
    ci.dwSize = 1;
    SetConsoleCursorInfo(GetStdHandle(STD_OUTPUT_HANDLE), &ci);

    std::cout << "LicenseWMI Generator v1.0" << std::endl;

    run("Reading 'hardware.dat'", "Hardware Data Loaded!", "Failed to Load Hardware Data!", []() {
        load();
    });

    run("Generating License", "Task Complete!", "Task Failed!", []() {
        generate();
    });

    run("Saving License Data", "Task Complete!", "Task Failed!", []() {
        save(license);
    });

    system("pause");

    return EXIT_SUCCESS;
}