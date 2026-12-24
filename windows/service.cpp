#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>

static wchar_t name[] = L"NginxActiveDefense";
static SERVICE_STATUS_HANDLE service;
static HANDLE stopping;

static void report(DWORD state, DWORD error = NO_ERROR) {
    if (!service) return;
    SERVICE_STATUS status = {};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwWin32ExitCode = error;
    if (state == SERVICE_RUNNING)
        status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) {
        status.dwCheckPoint = 1;
        status.dwWaitHint = 20000;
    }
    SetServiceStatus(service, &status);
}

static void WINAPI control(DWORD code) {
    if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN)
        SetEvent(stopping);
}

struct Handle {
    HANDLE value;
    ~Handle() { if (value) CloseHandle(value); }
};

static DWORD run() {
    wchar_t path[MAX_PATH];
    DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (!length || length >= MAX_PATH) return ERROR_BAD_PATHNAME;
    std::wstring dir(path);
    dir.resize(dir.rfind(L'\\'));
    std::wstring exe = dir + L"\\nginx.exe";
    std::wstring command = L"\"" + exe + L"\"";
    Handle job{CreateJobObjectW(nullptr, nullptr)};
    if (!job.value) return GetLastError();
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit = {};
    limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job.value, JobObjectExtendedLimitInformation,
                                 &limit, sizeof(limit))) return GetLastError();

    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child = {};
    if (!CreateProcessW(exe.c_str(), &command[0], nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, dir.c_str(),
                        &startup, &child)) return GetLastError();
    Handle master{child.hProcess}, thread{child.hThread};
    if (!AssignProcessToJobObject(job.value, master.value)) {
        DWORD error = GetLastError();
        TerminateProcess(master.value, error);
        return error;
    }
    if (ResumeThread(thread.value) == DWORD(-1)) return GetLastError();

    // Nginx creates this event after parsing the configuration and binding sockets.
    std::wstring eventName = L"Global\\ngx_quit_" + std::to_wstring(child.dwProcessId);
    Handle quit{};
    for (int i = 0; i < 150 && !quit.value; ++i) {
        if (WaitForSingleObject(master.value, 100) != WAIT_TIMEOUT)
            return ERROR_PROCESS_ABORTED;
        quit.value = OpenEventW(EVENT_MODIFY_STATE, FALSE, eventName.c_str());
    }
    if (!quit.value) return ERROR_SERVICE_REQUEST_TIMEOUT;
    report(SERVICE_RUNNING);
    HANDLE handles[] = {stopping, master.value};
    if (WaitForMultipleObjects(2, handles, FALSE, INFINITE) != WAIT_OBJECT_0)
        return ERROR_PROCESS_ABORTED;
    report(SERVICE_STOP_PENDING);
    SetEvent(quit.value);
    WaitForSingleObject(master.value, 10000);
    return NO_ERROR;
}

static void WINAPI serviceMain(DWORD, wchar_t **) {
    service = RegisterServiceCtrlHandlerW(name, control);
    if (!service) return;
    report(SERVICE_START_PENDING);
    DWORD result = run();
    report(SERVICE_STOPPED, result);
}

static BOOL WINAPI consoleControl(DWORD) {
    SetEvent(stopping);
    return TRUE;
}

int wmain(int argc, wchar_t **argv) {
    Handle stop{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (!stop.value) return GetLastError();
    stopping = stop.value;
    if (argc == 2 && !wcscmp(argv[1], L"--console")) {
        SetConsoleCtrlHandler(consoleControl, TRUE);
        return run();
    }
    SERVICE_TABLE_ENTRYW table[] = {{name, serviceMain}, {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(table) ? 0 : GetLastError();
}
