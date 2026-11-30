#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>

#include <thread>

#include "flutter_window.h"
#include "utils.h"

namespace {

// 单实例：命名 mutex（检测已有进程）+ 命名 event（请求已有进程显示窗口）。
// 用内核对象而非向已有窗口 PostMessage，是为了兼容完整性级别差异：
// 非提权的新实例向提权已有实例的窗口发消息会被 UIPI 拦截；
// SetEvent 不受 UIPI 限制，由已有实例在自己的线程里处理显示。
constexpr wchar_t kMutexName[] = L"Local\\Ant.SingleInstance.Mutex";
constexpr wchar_t kShowEventName[] = L"Local\\Ant.SingleInstance.ShowEvent";

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  flutter::DartProject project(L"data");

  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  // 静默启动：`--silent`（开机自启动项写入）时首帧不显示主窗口，仅托盘。
  // 必须在原生层拦截 —— Dart 侧只是"不调用 show()"，挡不住下面
  // FlutterWindow 首帧回调里的 Show()。
  bool silent_start = false;
  for (const auto &arg : command_line_arguments) {
    if (arg == "--silent") {
      silent_start = true;
      break;
    }
  }

  // ─── 单实例守卫（必须在创建任何窗口 / Flutter 引擎之前）───────────────────
  // 已有实例在跑（含提权/非提权组合，同一用户会话内共享 Local 命名空间）时，
  // 本进程直接退出。手动运行 → 先唤起已有实例的主窗口；`--silent`
  // （开机自启任务重复触发）→ 静默退出，不打扰。
  HANDLE show_event = ::CreateEventW(nullptr, FALSE, FALSE, kShowEventName);
  HANDLE mutex = ::CreateMutexW(nullptr, TRUE, kMutexName);
  if (mutex == nullptr || ::GetLastError() == ERROR_ALREADY_EXISTS) {
    // mutex == nullptr（含 ERROR_ACCESS_DENIED 的罕见情况）也按"已有实例"处理。
    if (show_event) {
      if (!silent_start) {
        ::SetEvent(show_event);
      }
      ::CloseHandle(show_event);
    }
    if (mutex) {
      // 已存在时初始所有权申请不生效，本进程不持有，直接关闭即可。
      ::CloseHandle(mutex);
    }
    return EXIT_SUCCESS;
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  window.SetShowOnStart(!silent_start);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(1100, 750);
  if (!window.Create(L"Ant", origin, size)) {
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  // 常驻监听：其他进程 SetEvent 请求显示主窗口 → 投递到 UI 线程处理。
  // detach 常驻至进程退出；event 句柄随进程由系统回收。
  if (show_event) {
    HWND hwnd = window.GetHandle();
    std::thread([show_event, hwnd]() {
      for (;;) {
        DWORD wait_result = ::WaitForSingleObject(show_event, INFINITE);
        if (wait_result != WAIT_OBJECT_0) {
          return;
        }
        ::PostMessage(hwnd, Win32Window::kWmSingleInstanceShow, 0, 0);
      }
    }).detach();
  }

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  ::CoUninitialize();
  return EXIT_SUCCESS;
}
