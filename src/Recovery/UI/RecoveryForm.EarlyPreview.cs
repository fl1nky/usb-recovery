using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace UsbRecovery
{
    public sealed partial class RecoveryForm
    {
        const int EarlyListLimit = 32;
        readonly List<EarlyPreviewSample> earlySamples = new List<EarlyPreviewSample>();
        readonly HashSet<string> earlyPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        EarlyPreviewWindow earlyWindow;

        void AcceptEarlySamples(RecoveryStageProgress update)
        {
            if (!busy || update == null || (update.State != "complete" && update.State != "reused") ||
                update.EarlySamples == null || String.IsNullOrEmpty(lastDirectory) ||
                !String.Equals(update.EarlyPreviewDirectory,lastDirectory,StringComparison.OrdinalIgnoreCase)) return;
            foreach (var sample in update.EarlySamples)
            {
                if (earlySamples.Count >= EarlyListLimit) break;
                if (sample == null || sample.Stage != update.Key || !earlyPaths.Add(sample.RelativePath)) continue;
                earlySamples.Add(sample);
                if (earlyWindow != null && !earlyWindow.IsDisposed) earlyWindow.AddSample(sample);
            }
            if (earlySamples.Count == 0) return;
            fileList.Text = "Ранний просмотр (" + earlySamples.Count + ")";
            fileList.AccessibleDescription = "Несколько записанных кандидатов. Только чтение, без экспорта.";
            fileList.Enabled = true;
        }

        void ResetEarlyPreview()
        {
            if (earlyWindow != null) earlyWindow.Dispose();
            earlyWindow = null;
            earlySamples.Clear(); earlyPaths.Clear();
            fileList.AccessibleDescription = null;
        }

        void ShowEarlyPreview()
        {
            if (!busy || !fileList.Enabled || earlySamples.Count == 0 || String.IsNullOrEmpty(lastDirectory)) return;
            if (earlyWindow != null && !earlyWindow.IsDisposed) { earlyWindow.Activate(); return; }
            earlyWindow = new EarlyPreviewWindow(lastDirectory);
            foreach (var sample in earlySamples) earlyWindow.AddSample(sample);
            // Modeless: the main window including Stop stays available.
            earlyWindow.Show(this);
        }
    }

    // A thumbnail or plain text is generated only when explicitly requested.
    // The sample is never opened by a shell handler and cannot be exported here.
    internal sealed class EarlyPreviewWindow : Form
    {
        readonly string root;
        readonly ComboBox list = new ComboBox();
        readonly Button read = new Button();
        readonly PictureBox picture = new PictureBox();
        readonly TextBox text = new TextBox();
        readonly Label status = new Label();
        CancellationTokenSource active;

        internal EarlyPreviewWindow(string root)
        {
            this.root = root;
            Text = "Ранний просмотр"; StartPosition = FormStartPosition.CenterParent;
            AutoScaleMode = AutoScaleMode.Dpi; ClientSize = new Size(640, 430); MinimumSize = new Size(380, 290);
            var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Padding = new Padding(12) };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent,100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            var note = new Label { Text = "Образцы из завершённых этапов, не полный каталог. Кандидат может быть фрагментом. Полноту исходного файла контрольная сумма не подтверждает.", AutoSize = true, Dock = DockStyle.Fill, Padding = new Padding(0,0,0,6) };
            layout.Controls.Add(note,0,0);
            list.DropDownStyle = ComboBoxStyle.DropDownList; list.Dock = DockStyle.Fill; list.AccessibleName = "Записанный кандидат";
            layout.Controls.Add(list,0,1);
            read.Text = "Проверить и показать"; read.AutoSize = true; read.Enabled = false; read.Name = "read-early-sample";
            read.Click += delegate { ReadSelected(); }; layout.Controls.Add(read,0,2);
            var surface = new Panel { Dock = DockStyle.Fill };
            picture.Dock = DockStyle.Fill; picture.SizeMode = PictureBoxSizeMode.Zoom; picture.Visible = false;
            text.ReadOnly = true; text.Multiline = true; text.Dock = DockStyle.Fill; text.ScrollBars = ScrollBars.Both;
            text.AccessibleName = "Содержимое кандидата"; text.Visible = false; surface.Controls.Add(picture); surface.Controls.Add(text);
            layout.Controls.Add(surface,0,3);
            status.Dock = DockStyle.Fill; status.AutoSize = true; status.Text = "Содержимое ещё не читалось.";
            layout.Controls.Add(status,0,4); Controls.Add(layout);
            list.SelectedIndexChanged += delegate
            {
                ClearDisplayed();
                status.Text = "Содержимое ещё не читалось.";
                read.Enabled = active == null && list.SelectedItem != null;
            };
        }

        internal void AddSample(EarlyPreviewSample sample)
        {
            list.Items.Add(sample);
            if (list.SelectedIndex < 0) list.SelectedIndex = 0;
        }

        internal static RecoveryPreview ReadSample(string root, EarlyPreviewSample sample, CancellationToken token)
        {
            if (sample == null) throw new ArgumentNullException("sample");
            return SafeRecoveryPreview.Read(root, new RecoveredItem
                { Path = sample.RelativePath, Bytes = sample.Bytes, Sha256 = sample.Sha256 }, token);
        }

        void ClearDisplayed()
        {
            var old = picture.Image; picture.Image = null;
            if (old != null) old.Dispose();
            picture.Visible = false; text.Clear(); text.Visible = false;
        }

        async void ReadSelected()
        {
            var sample = list.SelectedItem as EarlyPreviewSample;
            if (sample == null || active != null) return;
            var cancel = new CancellationTokenSource(); active = cancel;
            read.Enabled = list.Enabled = false; ClearDisplayed(); status.Text = "Проверка содержимого…";
            try
            {
                var preview = await Task.Run(() => ReadSample(root, sample, cancel.Token));
                if (IsDisposed || Disposing || cancel.IsCancellationRequested)
                {
                    if (preview.Image != null) preview.Image.Dispose();
                    return;
                }
                if (preview.Image != null) { picture.Image = preview.Image; picture.Visible = true; }
                if (preview.Text != null) { text.Text = preview.Text; text.Visible = true; }
                string caveat = sample.Stage == "text" ? "Это текстовый фрагмент, не исходный документ. " : "";
                status.Text = caveat + preview.Message;
            }
            catch (OperationCanceledException) { }
            catch (IOException e) { if (!IsDisposed && !Disposing) status.Text = e.Message; }
            catch (UnauthorizedAccessException) { if (!IsDisposed && !Disposing) status.Text = "Нет доступа к кандидату."; }
            finally
            {
                active = null; cancel.Dispose();
                if (!IsDisposed && !Disposing) list.Enabled = read.Enabled = true;
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (active != null) active.Cancel();
                var old = picture.Image; picture.Image = null;
                if (old != null) old.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
