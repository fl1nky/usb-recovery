// UI-only regressions on an isolated off-screen, non-activating form.
// Never refreshes devices, opens a chooser or starts recovery.
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;
using UsbRecovery;

public static class AdaptiveRecoveryUiTests
{
    static int checks;
    static void Check(bool value, string message) { checks++; if (!value) throw new Exception(message); }
    static T Field<T>(RecoveryForm form, string name) where T : class {
        return typeof(RecoveryForm).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic).GetValue(form) as T;
    }

    sealed class HiddenHost : Form
    {
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override CreateParams CreateParams {
            get {
                var value = base.CreateParams;
                value.ExStyle |= 0x08000000; // WS_EX_NOACTIVATE
                return value;
            }
        }
    }

    static void Pump() { for (int i=0; i<3; i++) Application.DoEvents(); }
    static void Shot(Control child, string folder, string name) {
        using (var bitmap = new Bitmap(child.Width, child.Height)) {
            child.DrawToBitmap(bitmap, new Rectangle(Point.Empty, bitmap.Size));
            bitmap.Save(Path.Combine(folder, name + ".png"), ImageFormat.Png);
        }
    }
    static void BoundsInContent(Control c, Control content, string label) {
        Rectangle r = content.RectangleToClient(c.RectangleToScreen(c.ClientRectangle));
        Check(c.Width > 0 && c.Height > 0 && r.Top >= 0 && r.Left >= 0 &&
            r.Right <= content.ClientSize.Width && r.Bottom <= content.ClientSize.Height,
            label + " is not contained in the scrollable content: " + r + " size " + content.ClientSize);
    }

    static void MeasureMethods(RecoverySettingsPanel settings)
    {
        var flags = TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix | TextFormatFlags.TextBoxControl;
        int cards = 0;
        foreach (TabPage page in settings.TabPages)
        {
            settings.SelectedTab = page;
            Pump();
            var flow = page.Controls.OfType<FlowLayoutPanel>().Single();
            Check(!flow.HorizontalScroll.Visible, "method page must wrap without horizontal scrolling");
            foreach (SurfaceCard card in flow.Controls.OfType<SurfaceCard>())
            {
                var check = card.Controls.OfType<CheckBox>().FirstOrDefault();
                if (check == null) continue;
                var text = card.Controls.OfType<Label>().Single();
                int width = Math.Max(24, text.ClientSize.Width - text.Padding.Horizontal - 4);
                int needed = TextRenderer.MeasureText(text.Text, text.Font, new Size(width, 32767), flags).Height + text.Padding.Vertical;
                Check(text.ClientSize.Height >= needed, check.Name + ": clipped method description, needed " + needed + " vs " + text.ClientSize.Height);
                cards++;
            }
        }
        Check(cards == 29, "all 29 original method and file-type cards remain available");
        settings.SelectedIndex = 0;
    }

    static void CheckLargerMethodFonts(RecoverySettingsPanel settings)
    {
        settings.SelectedIndex = 2;
        Pump();
        var card = settings.SelectedTab.Controls.OfType<FlowLayoutPanel>().Single().Controls.OfType<SurfaceCard>()
            .Where(item => item.Controls.OfType<CheckBox>().Any())
            .OrderByDescending(item => item.Controls.OfType<Label>().Single().Text.Length).First();
        var check = card.Controls.OfType<CheckBox>().Single();
        var description = card.Controls.OfType<Label>().Single();
        Font originalTitle = check.Font, originalDescription = description.Font;
        var flags = TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix | TextFormatFlags.TextBoxControl;
        foreach (float factor in new [] { 1.25F, 1.5F })
        using (var title = new Font(originalTitle.FontFamily, originalTitle.Size * factor, originalTitle.Style))
        using (var text = new Font(originalDescription.FontFamily, originalDescription.Size * factor, originalDescription.Style))
        {
            try
            {
                check.Font = title; description.Font = text; Pump();
                int width = Math.Max(24, description.ClientSize.Width - description.Padding.Horizontal - 4);
                int required = TextRenderer.MeasureText(description.Text, text, new Size(width, 32767), flags).Height + description.Padding.Vertical;
                Check(description.Height >= required, "enlarged method text " + factor + " not clipped");
            }
            finally { check.Font = originalTitle; description.Font = originalDescription; Pump(); }
        }
        settings.SelectedIndex = 0;
    }

    [STAThread] public static int Main(string[] args)
    {
        string output = args.Length > 0 ? args[0] : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "adaptive-ui");
        // The repository's run_test.ps1 supplies the checkout root by default.
        // Keep generated screenshots out of tracked sources in that mode.
        if (Directory.Exists(Path.Combine(output, "src", "Recovery")))
            output = Path.Combine(output, ".build", "perf-ui", "shots");
        Directory.CreateDirectory(output);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
        using (var host = new HiddenHost { ShowInTaskbar = false, StartPosition = FormStartPosition.Manual,
            Location = new Point(-20000, -20000), ClientSize = new Size(835, 720) })
        using (var page = new RecoveryForm(false) { TopLevel = false, FormBorderStyle = FormBorderStyle.None,
            Dock = DockStyle.Fill, MinimumSize = Size.Empty })
        {
            host.Controls.Add(page);
            host.Show(); page.Show(); Pump();
            var root = Field<TableLayoutPanel>(page, "recoveryLayout");
            var activity = Field<RecoveryActivityView>(page, "activityView");
            var options = Field<RecoverySettingsPanel>(page, "searchSettings");
            var profile = Field<ComboBox>(page, "profile");
            var hint = Field<Label>(page, "profileHint");
            var safety = Field<Label>(page, "sourceHelp");
            var start = Field<Button>(page, "start");
            var stop = Field<Button>(page, "stop");
            var results = Field<Button>(page, "fileList");
            var continuation = Field<Button>(page, "continueJob");
            var status = Field<RecoveryRunStatusCard>(page, "runStatusCard");
            var journal = Field<CheckBox>(page, "journalToggle");
            var log = Field<TextBox>(page, "log");

            foreach (var size in new[] { new Size(835,720), new Size(1040,910), new Size(770,665) })
            {
                host.ClientSize = size;
                page.SetExpertMode(false);
                Pump();
                Check(!page.HorizontalScroll.Visible, "normal recovery page should never force horizontal scroll");
                Check(size.Height < 700 || !page.VerticalScroll.Visible, "compact idle layout fits " + size + ": root=" + root.Bounds +
                    " client=" + page.ClientSize + " display=" + page.DisplayRectangle + " scroll min=" + page.AutoScrollMinSize +
                    " scroll position=" + page.AutoScrollPosition + " padding=" + page.Padding + " AutoScrollMargin=" + page.AutoScrollMargin);
                BoundsInContent(activity, root, "activity summary");
                BoundsInContent(start, root, "start");
                BoundsInContent(results, root, "files");
                Check(safety.Width > 500 && safety.Height >= safety.Font.Height, "privilege information has full-width row");
                Check(hint.Width > 500 && hint.Height >= hint.Font.Height, "profile description has full-width row");
                page.SetExpertMode(true); Pump();
                Check(options.Visible && options.Height >= 155, "expert methods not squeezed out in " + size);
                BoundsInContent(results, root, "expert results");
                Check(!page.HorizontalScroll.Visible, "expert mode no horizontal scrollbar");
                MeasureMethods(options);
            }

            CheckLargerMethodFonts(options);
            host.ClientSize = new Size(1040, 910); page.SetExpertMode(false); Pump();
            Shot(host, output, "wide-idle");
            // Existing operation UI gets a separate real status row. Exercise
            // exactly the production transition without invoking any I/O.
            host.ClientSize = new Size(770, 665); profile.SelectedIndex = 4;
            page.SetExpertMode(false); Pump();
            typeof(RecoveryForm).GetMethod("BeginActivity", BindingFlags.Instance | BindingFlags.NonPublic)
                .Invoke(page, new object[] {"Синтетический этап", "Проверка размещения, без чтения диска"});
            Field<Label>(page, "status").Text = "Синтетический этап: проверка отображения.";
            stop.Enabled = true;
            journal.Checked=true; Pump();
            Check(activity.IsActive && !activity.IsComplete && status.Visible, "active state is real, not a cosmetic percentage");
            Check(page.VerticalScroll.Visible && !page.HorizontalScroll.Visible, "overflow uses a vertical scrollable viewport");
            BoundsInContent(start, root, "start during phase");
            BoundsInContent(stop, root, "stop during phase");
            BoundsInContent(status, root, "run state");
            BoundsInContent(log, root, "expanded journal");
            Check(log.Height >= 60, "operation journal has readable height");
            page.ScrollControlIntoView(results); Pump();
            Rectangle reach = page.RectangleToClient(results.RectangleToScreen(results.ClientRectangle));
            Check(reach.Bottom <= page.ClientSize.Height && reach.Top >= 0, "files can be reached by scrolling");
            BoundsInContent(continuation, root, "continuation during phase");
            page.ScrollControlIntoView(start); Pump();
            Shot(host, output, "compact-active");

            host.ClientSize = new Size(1040,910); journal.Checked=false; page.SetExpertMode(true); Pump();
            Check(status.Visible && options.Visible, "expert toggle keeps progress and method selection");
            Check(profile.SelectedIndex == 4 && options.Selection().MetadataRescue, "layout retains chosen profile");
            MeasureMethods(options);
            Shot(host, output, "wide-expert");
            page.SetExpertMode(false); Pump();
            Shot(host, output, "wide-summary");
            host.Hide();
        }
        Console.WriteLine("PASS adaptive recovery UI ({0} assertions); synthetic state only. Screenshots: {1}",checks,output);
        return 0;
    }
}
