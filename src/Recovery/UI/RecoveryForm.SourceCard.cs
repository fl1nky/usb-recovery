using System.Drawing;
using System.Windows.Forms;

namespace UsbRecovery
{
    public sealed partial class RecoveryForm
    {
        private SurfaceCard BuildSourceCard()
        {
            var card = new SurfaceCard { Dock = DockStyle.Fill, Padding = new Padding(16, 12, 16, 12), Margin = new Padding(0, 4, 0, 8) };
            var grid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 4, Margin = Padding.Empty };
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 52));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 48));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 25));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            card.Controls.Add(grid);
            grid.Controls.Add(FieldLabel("Источник данных", disks), 0, 0);
            grid.Controls.Add(FieldLabel("Куда сохранить результат", destination), 1, 0);

            disks.DropDownStyle = ComboBoxStyle.DropDownList;
            Configure(refresh, "Обновить", delegate { RefreshDisks(); });
            grid.Controls.Add(InputWithAction(disks, refresh), 0, 1);
            destination.Text = ApplicationPaths.DefaultResultsDirectory;
            destination.ReadOnly = true;
            Configure(choose, "Выбрать…", delegate { ChooseDirectory(); });
            grid.Controls.Add(InputWithAction(destination, choose), 1, 1);

            Configure(resume, "Открыть образ…", delegate { ResumeImage(); });
            resume.Tag = "primary";
            resume.AccessibleDescription = "Открыть существующий образ диска для анализа";
            // Full-width safety guidance below the actual inputs; at small
            // widths the privilege warning used to be squeezed beside the button.
            var imageAction = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Margin = new Padding(0, 0, 12, 0) };
            imageAction.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 155));
            imageAction.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            imageAction.Controls.Add(resume, 0, 0);
            imageAction.Controls.Add(new Label { Text = "RAW / E01 / Ex01", Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft, ForeColor = UiTheme.Muted, Font = new Font("Segoe UI", 8.5F) }, 1, 0);
            grid.Controls.Add(imageAction, 0, 2);
            grid.Controls.Add(new Label { Name = "destination-safety", Text = "Другой физический диск · около 4 объёмов источника + 1 ГБ",
                Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = UiTheme.Muted, Font = new Font("Segoe UI", 8.5F) }, 1, 2);

            sourceHelp.Name = "source-safety";
            sourceHelp.Text = Elevation.IsElevated
                ? "Подключи флешку или выбери образ."
                : "Образы доступны без прав администратора. Для физической флешки и PhotoRec потребуется перезапуск с правами.";
            sourceHelp.AutoEllipsis = false;
            sourceHelp.Dock = DockStyle.Fill;
            sourceHelp.TextAlign = ContentAlignment.MiddleLeft;
            sourceHelp.Font = new Font("Segoe UI", 9F);
            sourceHelp.ForeColor = UiTheme.Muted;
            sourceHelp.Margin = new Padding(0, 3, 12, 0);
            grid.Controls.Add(sourceHelp, 0, 3); grid.SetColumnSpan(sourceHelp, 2);
            return card;
        }

        private static bool HasDeviceAccess()
        {
            return Elevation.CanReadPhysicalDisks;
        }

        private void OfferElevatedWindow()
        {
            const string prompt = "Для чтения физической флешки Windows нужны права администратора. Открыть отдельное окно с этими правами? Затем выбери флешку ещё раз.";
            if (MessageBox.Show(this, prompt, "Доступ к флешке", MessageBoxButtons.YesNo,
                MessageBoxIcon.Information, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            try
            {
                var launch = new System.Diagnostics.ProcessStartInfo(typeof(RecoveryForm).Assembly.Location)
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WorkingDirectory = System.AppDomain.CurrentDomain.BaseDirectory
                };
                using (var window = System.Diagnostics.Process.Start(launch)) { }
            }
            catch (System.ComponentModel.Win32Exception error)
            {
                if (error.NativeErrorCode != 1223)
                    MessageBox.Show(this, error.Message, "Не удалось открыть окно");
            }
        }

        private static Label FieldLabel(string text, Control input)
        {
            input.AccessibleName = text;
            return new Label { Text = text, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 10F, FontStyle.Bold), Margin = Padding.Empty };
        }

        private static TableLayoutPanel InputWithAction(Control input, Button action)
        {
            var row = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Margin = new Padding(0, 0, 12, 0) };
            row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            row.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 96));
            input.Dock = DockStyle.Fill;
            input.Margin = new Padding(0, 4, 8, 0);
            row.Controls.Add(input, 0, 0);
            row.Controls.Add(action, 1, 0);
            return row;
        }
    }
}
