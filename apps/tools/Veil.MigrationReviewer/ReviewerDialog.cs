// SPDX-License-Identifier: MPL-2.0
using System.Drawing;
using System.Windows.Forms;
using Veil.VolumeBroker;

namespace Veil.MigrationReviewer;

internal sealed class ReviewerDialog : Form
{
    private readonly CheckBox[] confirmations = new CheckBox[4];
    private readonly Button approve = new() { Text = "Sign this exact proposal", AutoSize = true, Enabled = false };
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 150 };
    private readonly CancellationToken cancellation;
    private bool approved;

    private ReviewerDialog(CefMigrationApprovalReview review, CancellationToken cancellation)
    {
        this.cancellation = cancellation;
        Text = "VEIL | Independent migration review";
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(760, 480);
        Size = new Size(1000, 720);
        AutoScaleMode = AutoScaleMode.Dpi;
        RightToLeft = RightToLeft.No;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Padding = new Padding(16) };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(new Label
        {
            Text = "Review all four sections. Signing authorizes this exact metadata proposal; it does not migrate data.\r\n" +
                "Sensitive content. Links are plain text. Closing, cancelling or timeout refuses the review.",
            AutoSize = true, Margin = new Padding(0, 0, 0, 12)
        }, 0, 0);
        var tabs = new TabControl { Dock = DockStyle.Fill };
        AddTab(0, "Identity / summary", ReviewText.Summary(review));
        AddTab(1, "Existing destination", ReviewText.Projection(review.Baseline.Data));
        AddTab(2, "Source to append", ReviewText.Projection(review.Source));
        AddTab(3, "Resulting destination", ReviewText.Projection(review.Candidate.Data));
        layout.Controls.Add(tabs, 0, 1);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(0, 8, 0, 0) };
        var refuse = new Button { Text = "Refuse / close", AutoSize = true, DialogResult = DialogResult.Cancel };
        buttons.Controls.Add(approve);
        buttons.Controls.Add(refuse);
        CancelButton = refuse;
        // No AcceptButton, default approval, automatic signing or navigation.
        approve.Click += (_, _) =>
        {
            if (cancellation.IsCancellationRequested || !confirmations.All(check => check.Checked)) return;
            approved = true;
            DialogResult = DialogResult.OK;
            Close();
        };
        layout.Controls.Add(buttons, 0, 2);
        Controls.Add(layout);
        Shown += (_, _) => { refuse.Focus(); timer.Start(); };
        timer.Tick += (_, _) =>
        {
            if (!cancellation.IsCancellationRequested) return;
            approved = false;
            DialogResult = DialogResult.Cancel;
            Close();
        };

        void AddTab(int index, string title, string content)
        {
            var page = new TabPage(title);
            var section = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, Padding = new Padding(8) };
            section.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            section.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            var text = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
                WordWrap = false, ScrollBars = ScrollBars.Both, MaxLength = 0, ShortcutsEnabled = false,
                Font = SystemFonts.MessageBoxFont, Text = content };
            if (!string.Equals(text.Text, content, StringComparison.Ordinal))
                throw new InvalidDataException("Review text was not represented exactly.");
            var check = new CheckBox { Text = "I reviewed every item in this section", AutoSize = true, Checked = false };
            confirmations[index] = check;
            check.CheckedChanged += (_, _) => approve.Enabled = !cancellation.IsCancellationRequested &&
                confirmations.All(item => item is not null && item.Checked);
            section.Controls.Add(text, 0, 0);
            section.Controls.Add(check, 0, 1);
            page.Controls.Add(section);
            tabs.TabPages.Add(page);
        }
    }

    internal static bool Confirm(CefMigrationApprovalReview review, CancellationToken cancellation)
    {
        if (cancellation.IsCancellationRequested) return false;
        bool result = false;
        var ui = new Thread(() =>
        {
            try
            {
                if (cancellation.IsCancellationRequested) return;
                using var dialog = new ReviewerDialog(review, cancellation);
                result = dialog.ShowDialog() == DialogResult.OK && dialog.approved && !cancellation.IsCancellationRequested;
            }
            catch (Exception error) when (error is not OutOfMemoryException) { result = false; }
        }) { IsBackground = true };
        ui.SetApartmentState(ApartmentState.STA);
        ui.Start();
        ui.Join();
        return result && !cancellation.IsCancellationRequested;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) timer.Dispose();
        base.Dispose(disposing);
    }
}
