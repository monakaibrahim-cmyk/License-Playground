#include <algorithm>
#include <atomic>
#include <chrono>
#include <comdef.h>
#include <fcntl.h>
#include <format>
#include <intrin.h>
#include <io.h>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <thread>
#include <vector>
#include <WbemIdl.h>
#include <Windows.h>

#pragma comment(lib, "wbemuuid.lib")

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

PC_INFO info = {};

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
        std::cout << "\033[31m   >> Details: " << err_details << "\033[0m" << std::endl;
    }
}

std::string sanitize(std::string string)
{
    auto start = std::find_if_not(string.begin(), string.end(), ::isspace);
    auto end = std::find_if_not(string.rbegin(), string.rend(), ::isspace).base();

    if (start >= end)
    {
        return "";
    }

    string = std::string(start, end);

    string.erase(std::remove_if(string.begin(), string.end(), [](unsigned char c) {
        return c < 32 || c > 126;
    }),
    string.end());

    return string;
}

std::string date(std::chrono::system_clock::time_point time)
{
    return std::format("{:%Y-%m-%d}", time);
}

std::string CPU()
{
    int data[4];
    __cpuid(data, 1);
    std::stringstream string;

    string << std::hex << std::uppercase << std::setfill('0') << std::setw(8) << data[3] << std::setw(8) << data[0];

    return string.str();
}

std::string disk()
{
    HANDLE hFile = CreateFileW(
        L"\\\\.\\PhysicalDrive0",
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
        OPEN_EXISTING,
        0,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE)
    {
        DWORD error = GetLastError();

        LPVOID buffer;

        FormatMessage(
            FORMAT_MESSAGE_ALLOCATE_BUFFER |
            FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
            NULL,
            error,
            MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
            (LPTSTR)&buffer,
            0,
            NULL
        );

        std::cerr << "Operation failed with error " << error << ": " << (LPCSTR)buffer << std::endl;

        LocalFree(buffer);

        return "UNKNOWN";
    }

    STORAGE_PROPERTY_QUERY query = { StorageDeviceProperty, PropertyStandardQuery };
    BYTE buffer[1024];
    DWORD bytes;

    if (DeviceIoControl(
        hFile,
        IOCTL_STORAGE_QUERY_PROPERTY,
        &query,
        sizeof(query),
        buffer,
        sizeof(buffer),
        &bytes,
        NULL)
    )
    {
        STORAGE_DEVICE_DESCRIPTOR* description = (STORAGE_DEVICE_DESCRIPTOR*)buffer;

        if (description->SerialNumberOffset != 0 && description->SerialNumberOffset < bytes)
        {
            const char* pointer = reinterpret_cast<const char*>(buffer + description->SerialNumberOffset);

            size_t max = bytes - description->SerialNumberOffset;

            std::string serial(pointer, max);

            return sanitize(serial);
        }
    }

    CloseHandle(hFile);

    return "UNKNOWN";
}

std::string WMI_PROPERTY(const std::wstring& table, const std::wstring& property)
{
    std::string result = "UNKNOWN";

    HRESULT hResult = CoInitializeEx(0, COINIT_MULTITHREADED);

    if (FAILED(hResult))
    {
        return result;
    }

    hResult = CoInitializeSecurity(
        NULL,
        -1,
        NULL,
        NULL,
        RPC_C_AUTHN_LEVEL_DEFAULT,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        NULL,
        EOAC_NONE,
        NULL
    );

    IWbemLocator* pLocator = NULL;
    hResult = CoCreateInstance(
        CLSID_WbemLocator,
        0,
        CLSCTX_INPROC_SERVER,
        IID_IWbemLocator,
        (LPVOID*)&pLocator
    );

    if (FAILED(hResult))
    {
        CoUninitialize();
        return result;
    }

    IWbemServices* pService = NULL;
    hResult = pLocator->ConnectServer(
        _bstr_t(L"ROOT\\CIMV2"),
        NULL,
        NULL,
        0,
        NULL,
        0,
        0,
        &pService
    );

    if (FAILED(hResult))
    {
        pLocator->Release();
        CoUninitialize();
        return result;
    }

    IEnumWbemClassObject* pEnumerator = NULL;
    std::wstring query = L"SELECT " + property + L" FROM " + table;

    hResult = pService->ExecQuery(
        bstr_t(L"WQL"),
        bstr_t(query.c_str()),
        WBEM_FLAG_FORWARD_ONLY |
        WBEM_FLAG_RETURN_IMMEDIATELY,
        NULL,
        &pEnumerator
    );

    if (SUCCEEDED(hResult))
    {
        IWbemClassObject* object = NULL;
        ULONG ret = 0;

        while (pEnumerator)
        {
            hResult = pEnumerator->Next(WBEM_INFINITE, 1, &object, &ret);

            if (ret == 0)
            {
                break;
            }

            VARIANT props;
            VariantInit(&props);
            hResult = object->Get(property.c_str(), 0, &props, 0, 0);

            if (SUCCEEDED(hResult) && props.vt == VT_BSTR)
            {
                _bstr_t bstrVal(props.bstrVal);
                result = (const char*)bstrVal;
            }

            VariantClear(&props);
            object->Release();
            break;
        }
    }

    pService->Release();
    pLocator->Release();
    pEnumerator->Release();
    CoUninitialize();

    return result;
}

void save(const PC_INFO& p)
{
    HANDLE hFile = CreateFileW(
        L"Hardware.dat",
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

        if (!WriteFile(hFile, &p.magic, sizeof(p.magic), &written, NULL))
        {
            throw std::runtime_error("Unable to Write magic data to 'Hardware.dat'.");
        }

        if (!WriteFile(hFile, &p.version, sizeof(p.version), &written, NULL))
        {
            throw std::runtime_error("Unable to Write version data to 'Hardware.dat'.");
        }

        auto write = [&](const std::string& string)
        {
            size_t length = string.length();

            if (!WriteFile(hFile, &length, sizeof(length), &written, NULL))
            {
                throw std::runtime_error("Unable to Write size to 'Hardware.dat'.");
            }

            if (!WriteFile(hFile, string.c_str(), (DWORD)length, &written, NULL))
            {
                throw std::runtime_error("Unable to Write data to 'Hardware.dat'.");
            }
        };

        write(p.cpu_id);
        write(p.bios_id);
        write(p.serial_id);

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

void generate()
{
    info.magic = 0x52434553;
    info.version = 1;
    info.cpu_id = sanitize(CPU());
    info.bios_id = sanitize(WMI_PROPERTY(L"Win32_ComputerSystemProduct", L"UUID"));
    info.serial_id = sanitize(disk());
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

    std::cout << "WMI Information Generator v1.0" << std::endl;

    run("Generating WMI Information", "Task Complete!", "Task Failed!", []() {
        generate();
    });

    run("Saving Hardware Data", "Task Complete!", "Task Failed!", []() {
        save(info);
    });

    system("pause");

    return EXIT_SUCCESS;
}