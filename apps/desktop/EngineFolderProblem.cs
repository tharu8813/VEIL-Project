using System.IO;
using System.Runtime.InteropServices;

namespace Veil.Desktop;

/// <summary>
/// Explains why WebView2 could not start a browser process for a profile. The runtime reports both an
/// unwritable data folder and a lock file held by someone else as ERROR_BUSY, so look at the folder.
/// Only called after a failure; never changes permissions or existing files.
/// </summary>
internal static class EngineFolderProblem
{
    private const int Busy = unchecked((int)0x800700AA); // HRESULT_FROM_WIN32(ERROR_BUSY)

    internal static string Describe(Exception error, string engineFolder)
    {
        if (error is not COMException { HResult: Busy })
            return $"탭을 열 수 없습니다. WebView2 런타임과 프로필을 확인하세요. (0x{error.HResult:X8})";
        string data = Path.Combine(engineFolder, "EBWebView");
        try
        {
            using var probe = new FileStream(Path.Combine(data, $"veil-write-check-{Guid.NewGuid():N}.tmp"),
                FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            return $"탭을 열 수 없습니다. 엔진 데이터 폴더에 쓸 수 없습니다. 보호 저장소의 잠금과 권한을 확인하세요. (0x{failure.HResult:X8})";
        }
        try
        {
            using var held = new FileStream(Path.Combine(data, "lockfile"), FileMode.Open, FileAccess.Read, FileShare.None);
        }
        catch (FileNotFoundException) { }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            return $"탭을 열 수 없습니다. 다른 엔진 프로세스가 프로필을 사용 중입니다. 잠시 후 새 탭을 다시 여세요. (0x{failure.HResult:X8})";
        }
        return $"탭을 열 수 없습니다. 엔진 데이터 폴더가 사용 중이었습니다. 새 탭을 다시 여세요. (0x{Busy:X8})";
    }
}
