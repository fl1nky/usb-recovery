// Results catalogue view toggle: synthetic files, no device enumeration or export.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using UsbRecovery;

public static class ResultsPreviewLayoutTests
{
    static int checks;
    static void Check(bool value,string label){checks++;if(!value)throw new Exception(label);}
    static T Field<T>(RecoveryFilesForm f,string name){return (T)typeof(RecoveryFilesForm).GetField(name,BindingFlags.Instance|BindingFlags.NonPublic).GetValue(f);}
    static void Pump(){for(int i=0;i<4;i++){Application.DoEvents();Thread.Sleep(10);}}
    static void Until(Func<bool> ready,string label){
        var watch=Stopwatch.StartNew();
        while(!ready()&&watch.ElapsedMilliseconds<8000){Application.DoEvents();Thread.Sleep(15);}
        Check(ready(),label);
    }
    static string Hash(string path){using(var input=File.OpenRead(path))using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(input)).Replace("-","");}
    static RecoveredItem Item(string folder,string name,string category){
        string path=Path.Combine(folder,name);
        var item=new RecoveredItem{Name=name,Path=name,Extension=Path.GetExtension(name),Category=category,Method="Synthetic",
            Status="Требует проверки",QualityLabel="Требует проверки",Sha256=Hash(path),Bytes=new FileInfo(path).Length};
        item.OriginalLocations.Add(new OriginalLocation{Path="/Family/"+name,Status="verified_parent_chain",VolumeOffset=0,CandidatePath=name});
        return item;
    }
    sealed class HiddenHost:Form
    {
        protected override bool ShowWithoutActivation{get{return true;}}
        protected override CreateParams CreateParams{get{var p=base.CreateParams;p.ExStyle|=0x08000000;return p;}}
    }
    static void Shot(Control control,string folder,string name){
        using(var image=new Bitmap(control.Width,control.Height)){
            control.DrawToBitmap(image,new Rectangle(Point.Empty,image.Size));
            image.Save(Path.Combine(folder,name+".png"),ImageFormat.Png);
        }
    }
    static void Reachable(RecoveryFilesForm page,Control c,string label){
        Rectangle r=page.RectangleToClient(c.RectangleToScreen(c.ClientRectangle));
        Check(c.Visible&&r.Width>0&&r.Height>0&&r.Left>=0&&r.Top>=0&&r.Right<=page.ClientSize.Width&&r.Bottom<=page.ClientSize.Height,
            label+" inaccessible: "+r+" vs "+page.ClientSize);
    }
    static bool F6(RecoveryFilesForm page){
        object[] args={new Message(),Keys.F6};
        return (bool)typeof(RecoveryFilesForm).GetMethod("ProcessCmdKey",BindingFlags.Instance|BindingFlags.NonPublic).Invoke(page,args);
    }

    [STAThread] public static int Main(string[] args)
    {
        string output=args.Length>0?args[0]:Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"preview-layout");
        if(Directory.Exists(Path.Combine(output,"src","Recovery")))output=Path.Combine(output,".build","perf-results-preview","test");
        output=Path.Combine(output,Guid.NewGuid().ToString("N"));Directory.CreateDirectory(output);
        string folder=Path.Combine(output,"result");Directory.CreateDirectory(folder);
        string photo=Path.Combine(folder,"000-photo.png");
        using(var bitmap=new Bitmap(120,80)){
            using(var g=Graphics.FromImage(bitmap)){g.Clear(Color.DarkSeaGreen);g.FillRectangle(Brushes.Teal,12,12,96,56);}
            bitmap.Save(photo,ImageFormat.Png);
        }
        string text=Path.Combine(folder,"001-note.txt");
        File.WriteAllText(text,"Синтетический текст для проверки.",new UTF8Encoding(false));
        var index=new RecoveryFileIndex{Candidates=2,Items=new List<RecoveredItem>{Item(folder,"000-photo.png","Фотографии"),Item(folder,"001-note.txt","Документы")}};
        File.WriteAllText(Path.Combine(folder,"files-index.json"),new JavaScriptSerializer().Serialize(index));
        string imageHash=Hash(photo),textHash=Hash(text);

        Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
        using(var host=new HiddenHost{ShowInTaskbar=false,StartPosition=FormStartPosition.Manual,
            Location=new Point(-20000,-20000),ClientSize=new Size(1200,820)})
        using(var page=new RecoveryFilesForm(folder){TopLevel=false,FormBorderStyle=FormBorderStyle.None,Dock=DockStyle.Fill,MinimumSize=Size.Empty})
        {
            host.Controls.Add(page);host.Show();page.Show();Pump();
            var split=Field<SplitContainer>(page,"content");
            var browser=Field<SplitContainer>(page,"browser");
            var grid=Field<DataGridView>(page,"grid");
            var tree=Field<TreeView>(page,"folders");
            var toggle=Field<Button>(page,"previewToggle");
            var query=Field<TextBox>(page,"query");
            var image=Field<PictureBox>(page,"previewImage");
            var status=Field<Label>(page,"previewMessage");
            var marked=Field<HashSet<string>>(page,"selected");
            var export=Field<Button>(page,"export");
            Check(!split.Panel1Collapsed&&!split.Panel2Collapsed,"normal width shows both panes");
            Until(()=>image.Image!=null&&status.Text.Contains("SHA256 совпал"),"real verified initial preview");
            page.ShowFolderBrowser(true);Pump();
            tree.SelectedNode=tree.Nodes[1].Nodes[0];query.Text="000-photo";Pump();
            Check(grid.Rows.Count==1&&((RecoveredItem)grid.Rows[0].Tag).Name=="000-photo.png","folder and text filters applied");
            Field<CheckBox>(page,"all").Checked=true;Pump();
            Check(marked.SetEquals(new[]{"000-photo.png"})&&export.Enabled,"photo marked without exporting");

            host.ClientSize=new Size(900,650);Pump();
            int splitGridWidth=grid.Width;
            Reachable(page,toggle,"preview toggle at minimum");Reachable(page,export,"export at minimum");
            Check(!page.HorizontalScroll.Visible,"minimum results window does not horizontally scroll");
            toggle.PerformClick();Pump();
            Check(split.Panel2Collapsed&&!split.Panel1Collapsed,"button hides only preview");
            Check(grid.Width>splitGridWidth+150,"list gains real usable width after hiding preview");
            Check(!browser.Panel1Collapsed&&query.Text=="000-photo"&&marked.SetEquals(new[]{"000-photo.png"}),"full-width list preserves folder, query, export marks");
            Check(grid.Columns[2].Visible==(grid.ClientSize.Width>780)&&grid.Columns[4].Visible==(grid.ClientSize.Width>950),
                "optional columns use actual visible grid width");
            Reachable(page,toggle,"list-mode toggle");Shot(host,output,"compact-list");

            host.ClientSize=new Size(1200,820);Pump();
            Check(split.Panel2Collapsed,"explicit list mode survives widening");
            Check(F6(page),"F6 consumed by results pane control");Pump();
            Check(!split.Panel1Collapsed&&!split.Panel2Collapsed,"F6 restores split layout");
            Until(()=>image.Visible&&image.Image!=null&&status.Text.Contains("SHA256 совпал"),"restored verified preview");
            Check(image.Image.Width==120&&image.Image.Height==80,"same image dimensions retained");
            Check(marked.Count==1&&grid.Rows.Count==1&&query.Text=="000-photo","marks/selection persist through keyboard toggle");
            Shot(host,output,"wide-split");

            // Simulate a constrained embedded viewport below the split minimum.
            // User can still request the verified image without an invisible list/preview.
            host.ClientSize=new Size(660,650);Pump();
            Check(split.Panel1Collapsed&&!split.Panel2Collapsed,"explicit preview becomes single-pane on narrow viewport");
            Reachable(page,toggle,"single-pane return button");
            Until(()=>image.Visible&&image.Image!=null&&status.Text.Contains("SHA256 совпал"),"narrow real image preview");
            Shot(host,output,"narrow-preview");
            Check(F6(page),"F6 returns from single-pane preview");Pump();
            Check(!split.Panel1Collapsed&&split.Panel2Collapsed&&grid.Visible,"narrow list returns");
            Check(marked.Contains("000-photo.png")&&!browser.Panel1Collapsed&&query.Text=="000-photo","narrow transition preserves data state");
            host.ClientSize=new Size(900,650);Pump();
            Check(split.Panel2Collapsed,"explicit list mode survives returning to minimum width");
            toggle.PerformClick();Pump();
            Check(!split.Panel1Collapsed&&!split.Panel2Collapsed,"button restores minimum split");
            Check(marked.Count==1&&export.Enabled,"export selection remains intact");
            Check(Hash(photo)==imageHash&&Hash(text)==textHash,"fixture source bytes unchanged");
            host.Hide();
        }
        Console.WriteLine("PASS ResultsPreviewLayoutTests: {0} checks; synthetic data only. Screenshots: {1}",checks,output);
        return 0;
    }
}
