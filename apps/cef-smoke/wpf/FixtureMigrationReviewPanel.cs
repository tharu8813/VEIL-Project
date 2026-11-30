// SPDX-License-Identifier: MPL-2.0
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using Veil.Desktop;

namespace Veil.Cef;

// Fixture-only WPF presentation. No file chooser, profile read, navigation
// or write authority. The owner supplies a fresh synthetic source and guard.
internal sealed class FixtureMigrationReviewPanel : StackPanel
{
    private readonly CefLibraryMigrationStore store;
    private readonly Func<CefLibraryProjection> source;
    private readonly Func<bool> authorized;
    private CefMigrationPreview? pending;
    private bool finished;
    internal Button ConfirmButton { get; } = new() { Content = "이전 확인", IsEnabled = false, MinWidth = 100 };
    internal Button CancelButton { get; } = new() { Content = "취소", MinWidth = 100 };
    internal TextBlock Summary { get; } = new() { TextWrapping = TextWrapping.Wrap };
    internal TextBlock Outcome { get; } = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,12,0,0) };
    internal bool Committed { get; private set; }

    internal FixtureMigrationReviewPanel(CefLibraryMigrationStore store, Func<CefLibraryProjection> source,
        Func<bool> authorized)
    {
        this.store = store;
        this.source = source;
        this.authorized = authorized;
        Margin = new Thickness(20);
        Children.Add(new TextBlock { Text = "브라우저 데이터 이전 (개발 시험)", FontSize = 20,
            FontWeight = FontWeights.SemiBold });
        Children.Add(new TextBlock { Text = "WebView2 → CEF · 합성 데이터만 사용합니다. 실제 프로필은 변경되지 않습니다.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,8,0,16) });
        AutomationProperties.SetName(Summary, "이전 항목 요약");
        AutomationProperties.SetName(Outcome, "이전 결과");
        AutomationProperties.SetName(ConfirmButton, "시험 데이터 이전 확인");
        AutomationProperties.SetName(CancelButton, "시험 데이터 이전 취소");
        Children.Add(Summary);
        Children.Add(Outcome);
        var actions = new StackPanel { Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0,16,0,0) };
        ConfirmButton.Margin = new Thickness(8,0,0,0);
        actions.Children.Add(CancelButton);
        actions.Children.Add(ConfirmButton);
        Children.Add(actions);
        ConfirmButton.Click += (_, _) => Confirm();
        CancelButton.Click += (_, _) => Cancel();
        try
        {
            if (!authorized()) { Outcome.Text = "이전 권한이 없습니다."; return; }
            var status = store.Preview(source(), authorized, out pending);
            if (status != CefMigrationPreviewStatus.Ready || pending is null)
            {
                Outcome.Text = status switch
                {
                    CefMigrationPreviewStatus.Empty => "이전할 데이터가 없습니다.",
                    CefMigrationPreviewStatus.Invalid => "잘못된 데이터가 포함되어 있습니다.",
                    CefMigrationPreviewStatus.Capacity => "저장 한도를 초과합니다.",
                    CefMigrationPreviewStatus.BookmarkCollision => "중복 북마크가 있습니다.",
                    CefMigrationPreviewStatus.FolderCollision => "북마크 폴더가 충돌합니다.",
                    _ => "현재 이전할 수 없습니다."
                };
                return;
            }
            Summary.Text =
                $"항목                 현재 / 추가 / 이전 후\n" +
                $"북마크               {pending.ResultBookmarks - pending.Bookmarks} / +{pending.Bookmarks} / {pending.ResultBookmarks}\n" +
                $"방문 기록            {pending.ResultVisits - pending.Visits} / +{pending.Visits} / {pending.ResultVisits}\n" +
                $"북마크 폴더          {pending.ResultFolders - pending.Folders} / +{pending.Folders} / {pending.ResultFolders}";
            ConfirmButton.IsEnabled = true;
        }
        catch (Exception error) when (RecoverableFailure.Is(error))
        {
            Cancel();
            Outcome.Text = "미리보기를 생성하지 못했습니다.";
        }
    }

    private void Confirm()
    {
        if (finished || pending is not { } preview) return;
        finished = true;
        ConfirmButton.IsEnabled = CancelButton.IsEnabled = false;
        pending = null;
        try
        {
            Committed = authorized() && store.Confirm(preview, source(), authorized);
            Outcome.Text = Committed ? "시험 데이터 이전 완료." : "이전 거부: 데이터를 다시 확인하세요.";
        }
        catch (Exception error) when (RecoverableFailure.Is(error))
        {
            Outcome.Text = "이전 거부: 데이터를 다시 확인하세요.";
        }
        finally { store.Cancel(preview); }
    }

    internal void Cancel()
    {
        if (finished) return;
        finished = true;
        ConfirmButton.IsEnabled = CancelButton.IsEnabled = false;
        if (pending is { } preview) store.Cancel(preview);
        pending = null;
        Outcome.Text = "이전 취소: 데이터가 변경되지 않았습니다.";
    }
}
