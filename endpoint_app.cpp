#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>

#include <iostream>
#include <string>
#include <vector>

#pragma comment(lib, "winhttp.lib")

namespace {
constexpr wchar_t kHost[] = L"secure-scope-demo.onrender.com";
constexpr wchar_t kPath[] = L"/api/endpoints/report";

std::wstring readLine(const wchar_t* prompt) {
    std::wcout << prompt;
    std::wstring value;
    std::getline(std::wcin, value);
    return value;
}

std::wstring readHidden(const wchar_t* prompt) {
    std::wcout << prompt;
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD oldMode = 0;
    if (!GetConsoleMode(input, &oldMode)) {
        std::wstring fallback;
        std::getline(std::wcin, fallback);
        return fallback;
    }
    SetConsoleMode(input, oldMode & ~ENABLE_ECHO_INPUT);
    std::wstring value;
    std::getline(std::wcin, value);
    SetConsoleMode(input, oldMode);
    std::wcout << L"\n";
    return value;
}

std::wstring quoteArg(const std::wstring& arg) {
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') { ++slashes; continue; }
        if (ch == L'"') {
            result.append(slashes * 2 + 1, L'\\');
            result += ch;
        } else {
            result.append(slashes, L'\\');
            result += ch;
        }
        slashes = 0;
    }
    result.append(slashes * 2, L'\\');
    result += L'"';
    return result;
}

bool runReadOnlyWindowsChecks(std::wstring& firewall, std::wstring& defender, std::wstring& version) {
    const std::wstring script =
        L"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); $ErrorActionPreference='Stop'; $fw='unknown'; try { $p=@(Get-NetFirewallProfile -ErrorAction Stop); "
        L"$off=@($p | Where-Object { $_.Enabled -eq $false }).Count; if ($p.Count -ge 3 -and $off -eq 0) { $fw='enabled' } "
        L"elseif ($off -gt 0) { $fw='disabled' } } catch {}; $av='unknown'; try { $d=Get-MpComputerStatus -ErrorAction Stop; "
        L"if ($d.AMServiceEnabled -and $d.AntivirusEnabled -and $d.RealTimeProtectionEnabled) { $av='enabled' } "
        L"elseif ((!$d.AMServiceEnabled) -or (!$d.AntivirusEnabled) -or (!$d.RealTimeProtectionEnabled)) { $av='disabled' } } catch {}; "
        L"$v=[Environment]::OSVersion.Version.ToString(); Write-Output ($fw+'|'+$av+'|'+$v)";
    std::wstring command = L"powershell.exe -NoProfile -NonInteractive -Command " + quoteArg(script);

    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE readPipe = nullptr, writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &security, 0)) return false;
    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = writePipe;
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION process{};
    BOOL started = CreateProcessW(nullptr, command.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
    CloseHandle(writePipe);
    if (!started) { CloseHandle(readPipe); return false; }

    // Bound the PowerShell check. Do not wait on the output pipe first: a stuck child
    // would otherwise keep the pipe open and make the read loop wait indefinitely.
    DWORD waitResult = WaitForSingleObject(process.hProcess, 15000);
    if (waitResult == WAIT_TIMEOUT) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 2000);
    }
    std::string output;
    char buffer[512];
    DWORD read = 0;
    while (ReadFile(readPipe, buffer, sizeof(buffer), &read, nullptr) && read)
        output.append(buffer, read);
    CloseHandle(readPipe);
    DWORD exitCode = 1;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (waitResult != WAIT_OBJECT_0 || exitCode != 0) return false;

    int needed = MultiByteToWideChar(CP_UTF8, 0, output.data(), static_cast<int>(output.size()), nullptr, 0);
    if (needed <= 0) return false;
    std::wstring result(needed, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, output.data(), static_cast<int>(output.size()), result.data(), needed);
    const size_t first = result.find_first_not_of(L"\r\n \t");
    if (first == std::wstring::npos) return false;
    result = result.substr(first);
    const size_t end = result.find_first_of(L"\r\n \t");
    if (end != std::wstring::npos) result.resize(end);
    const size_t a = result.find(L'|');
    const size_t b = a == std::wstring::npos ? a : result.find(L'|', a + 1);
    if (a == std::wstring::npos || b == std::wstring::npos) return false;
    firewall = result.substr(0, a);
    defender = result.substr(a + 1, b - a - 1);
    version = result.substr(b + 1);
    return (firewall == L"enabled" || firewall == L"disabled" || firewall == L"unknown") &&
           (defender == L"enabled" || defender == L"disabled" || defender == L"unknown") &&
           !version.empty() && version.size() <= 32;
}

bool validLabel(const std::wstring& label) {
    if (label.empty() || label.size() > 32) return false;
    for (size_t i = 0; i < label.size(); ++i) {
        wchar_t ch = label[i];
        bool alphaNumeric = (ch >= L'a' && ch <= L'z') || (ch >= L'A' && ch <= L'Z') || (ch >= L'0' && ch <= L'9');
        if (i == 0 && !alphaNumeric) return false;
        if (!alphaNumeric && ch != L' ' && ch != L'.' && ch != L'_' && ch != L'-') return false;
    }
    return true;
}

bool validKey(const std::wstring& key) {
    if (key.empty() || key.size() > 256) return false;
    for (wchar_t ch : key) if (ch < 33 || ch > 126) return false;
    return true;
}

std::string toUtf8(const std::wstring& value) {
    int length = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(length, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), length, nullptr, nullptr);
    return result;
}

std::string jsonEscape(const std::string& value) {
    std::string result;
    for (unsigned char ch : value) {
        if (ch == '"' || ch == '\\') { result += '\\'; result += static_cast<char>(ch); }
        else if (ch < 0x20) { }
        else result += static_cast<char>(ch);
    }
    return result;
}

bool sendReport(const std::wstring& label, const std::wstring& version,
                const std::wstring& firewall, const std::wstring& defender,
                const std::wstring& key, DWORD& status) {
    HINTERNET session = WinHttpOpen(L"SENTINEL-X Endpoint Check/1.0",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return false;
    WinHttpSetTimeouts(session, 5000, 5000, 8000, 8000);
    HINTERNET connection = WinHttpConnect(session, kHost, INTERNET_DEFAULT_HTTPS_PORT, 0);
    HINTERNET request = connection ? WinHttpOpenRequest(connection, L"POST", kPath, nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
    if (!request) { if (connection) WinHttpCloseHandle(connection); WinHttpCloseHandle(session); return false; }

    std::string body = "{\"label\":\"" + jsonEscape(toUtf8(label)) +
        "\",\"platform\":\"Windows\",\"os_version\":\"" + jsonEscape(toUtf8(version)) +
        "\",\"checks\":{\"firewall\":\"" + toUtf8(firewall) +
        "\",\"microsoft_defender\":\"" + toUtf8(defender) + "\"}}";
    std::wstring headers = L"Content-Type: application/json\r\nAuthorization: Bearer " + key + L"\r\n";
    BOOL sent = WinHttpSendRequest(request, headers.c_str(), static_cast<DWORD>(headers.size()),
        body.data(), static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()), 0);
    BOOL received = sent && WinHttpReceiveResponse(request, nullptr);
    DWORD size = sizeof(status);
    if (received) WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return received;
}

int run() {
    SetConsoleOutputCP(CP_UTF8);
    std::wcout << L"SENTINEL-X | Windows Endpoint Check\n\n"
        << L"This optional read-only check looks at Windows Firewall and Microsoft Defender status.\n"
        << L"It sends your chosen label, Windows release, and those two results over HTTPS to:\n"
        << L"  https://secure-scope-demo.onrender.com\n"
        << L"It does not read files, usernames, computer name, IP address, browsing history, or running apps.\n"
        << L"It does not change Windows settings. The submitted report is stored on the demo service.\n\n";
    std::wstring consent = readLine(L"Type YES to agree and run the check (anything else cancels): ");
    if (consent != L"YES") { std::wcout << L"\nCancelled. No check was run and nothing was sent.\n"; return 0; }

    std::wstring label = readLine(L"Choose a device label (example: My laptop): ");
    if (!validLabel(label)) { std::wcerr << L"Use 1-32 simple letters, numbers, spaces, dots, underscores, or hyphens; start with a letter or number.\n"; return 1; }
    std::wstring key = readHidden(L"Enter the demo access key from the project owner (typing is hidden): ");
    if (!validKey(key)) { std::wcerr << L"The access key is empty or contains unsupported characters. Nothing was sent.\n"; return 1; }

    std::wstring firewall, defender, version;
    if (!runReadOnlyWindowsChecks(firewall, defender, version)) {
        std::wcerr << L"Windows did not return a usable check result. No report was sent.\n";
        return 1;
    }
    DWORD status = 0;
    if (!sendReport(label, version, firewall, defender, key, status)) {
        std::wcerr << L"Could not reach the secure SENTINEL-X service. No report was confirmed.\n";
        return 1;
    }
    if (status == 201) {
        std::wcout << L"\nReport submitted. Open Endpoint Checks on the website and refresh the reports.\n"
            << L"Windows Firewall: " << firewall << L"\nMicrosoft Defender: " << defender << L"\n";
        return 0;
    }
    if (status == 401) std::wcerr << L"The access key was not accepted. No report was recorded.\n";
    else std::wcerr << L"The service returned HTTP " << status << L". No successful report was confirmed.\n";
    return 1;
}
}

int wmain() {
    int result = 1;
    try { result = run(); }
    catch (...) { std::wcerr << L"The check stopped unexpectedly. No result was confirmed.\n"; result = 1; }
    std::wcout << L"\nPress Enter to close this window...";
    std::wstring ignored;
    std::getline(std::wcin, ignored);
    return result;
}
