using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace UsbRecovery
{
    internal static class PhotoRecRunner
    {
        const string DefaultCommand = "partition_none,fileopt,everything,enable,wholespace,search";

        // The child's log is authoritative. If an owned descendant keeps either
        // write handle open after the scanner exits, EOF is not guaranteed.
        const int OutputDrainTimeoutMs = 5000;

        static Task Drain(Stream stream)
        {
            var task = stream.CopyToAsync(Stream.Null);
            // Cancellation may dispose a pipe before its async read unwinds.
            // Observe that late fault without suppressing errors on a normal run.
            task.ContinueWith(faulted => faulted.Exception.Handle(error => true), CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            return task;
        }

        internal static string Arguments(string image, string directory, bool deep, RecoveryOptions options)
        {
            string command = deep ? AdvancedEngines.DeepPhotoRecCommand : DefaultCommand;
            if (options != null) command = options.PhotoRecCommand();
            return "/log /logname " + Quote(Path.Combine(directory, "photorec.log")) +
                " /d " + Quote(Path.Combine(directory, "files")) + " /cmd " + Quote(image) + " " + command;
        }

        private static Process StartImageScanner(ProcessStartInfo start)
        {
            try
            {
                return Process.Start(start);
            }
            catch (System.ComponentModel.Win32Exception error)
            {
                if (error.NativeErrorCode != 740) throw;
                throw new IOException("Windows требует права администратора для PhotoRec. Для этого метода открой программу от имени администратора и продолжи сохранённый поиск.", error);
            }
        }

        static string Quote(string path)
        {
            if (path.Contains("\"") || path.EndsWith("\\", StringComparison.Ordinal))
                throw new IOException("Недопустимый путь.");
            return "\"" + path + "\"";
        }

        // The pipeline has its own overarching run lock, but RecoveryCore.Recover
        // is also called directly. Serialize specifically the PhotoRec output
        // preflight, worker lifetime and final log/candidate verification. Keep the
        // empty file: the exclusive OS handle, not its existence, is the lease,
        // so an owner crash cannot strand an otherwise empty output directory.
        private static FileStream AcquireOutputLease(string directory)
        {
            string path = RecoveryCatalog.SafeFile(directory, "photorec-run.lock");
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException error)
            {
                throw new IOException("В этой папке уже выполняется PhotoRec либо файл блокировки недоступен. Дождись завершения текущего поиска.", error);
            }
        }

        internal static int Run(string image, string directory, bool deep, RecoveryOptions options,
            CancellationToken cancel, Action<int> progress)
        {
            cancel.ThrowIfCancellationRequested();
            if (!File.Exists(RecoveryCore.ToolPath))
                throw new IOException("Не найден PhotoRec. Скопируй всю папку программы вместе с tools.");
            image = Path.GetFullPath(image);
            directory = Path.GetFullPath(directory);
            if (image.StartsWith(@"\\.\") || image.StartsWith(@"\\?\") || !File.Exists(image))
                throw new IOException("Для поиска нужна обычная непустая копия usb.dd.");
            // Acquire the source read lease before opening anything writable in
            // the destination (including a preexisting lock-file alias).
            using (var source = new FileStream(image, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var destination = AcquireOutputLease(directory))
            {
                cancel.ThrowIfCancellationRequested();
                if (source.Length == 0) throw new IOException("Образ пуст.");
                if (RecoveryStageFiles.Paths(directory, "photorec").Any())
                    throw new IOException("В папке уже есть данные PhotoRec. Открой сохранённый поиск или выбери новую папку.");

                var start = new ProcessStartInfo(RecoveryCore.ToolPath, Arguments(image, directory, deep, options)) {
                    UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = directory,
                    RedirectStandardOutput = true, RedirectStandardError = true
                };
                // Cygwin must preserve quoted Unicode paths as individual arguments.
                start.EnvironmentVariables["CYGWIN"] = "noglob";
                start.EnvironmentVariables["LANG"] = start.EnvironmentVariables["LC_ALL"] = "C.UTF-8";
                RecoveryCore.CheckRecoveryReserve(directory);
                using (var job = ProcessJob.ForLifetimeOnly())
                using (var process = StartImageScanner(start))
                {
                    job.Attach(process);
                    using (var stdout = process.StandardOutput)
                    using (var stderr = process.StandardError)
                    {
                        try
                        {
                            Task[] drains = { Drain(stdout.BaseStream), Drain(stderr.BaseStream) };
                            var clock = Stopwatch.StartNew();
                            long nextCount = 0;
                            while (!process.WaitForExit(1000))
                            {
                                cancel.ThrowIfCancellationRequested();
                                RecoveryCore.CheckRecoveryReserve(directory);
                                if (progress != null && clock.ElapsedMilliseconds >= nextCount)
                                {
                                    long startCount = clock.ElapsedMilliseconds;
                                    progress(CountCandidates(directory, cancel, false).Saved);
                                    long elapsed = clock.ElapsedMilliseconds - startCount;
                                    nextCount = clock.ElapsedMilliseconds + Math.Max(1000, 10 * elapsed);
                                }
                            }
                            cancel.ThrowIfCancellationRequested();
                            if (process.ExitCode != 0)
                                throw new IOException("PhotoRec завершился с кодом " + process.ExitCode + ". См. photorec.log.");
                            if (!Task.WaitAll(drains, OutputDrainTimeoutMs, cancel))
                                throw new IOException("Процесс PhotoRec завершился, но его вывод не закрылся. Полный поиск не подтверждён; уже найденные файлы сохранены.");
                        }
                        finally
                        {
                            // Also stop descendants when the root has already exited;
                            // do this before disposing our side of the redirected pipes.
                            job.Stop();
                            if (!process.HasExited) process.WaitForExit();
                        }
                    }
                }
                return VerifyCompletionAndCount(directory, cancel);
            }
        }

        struct CandidateCounts
        {
            public int Saved, SupportingTotal;
        }

        static bool Digit(char c) { return c >= '0' && c <= '9'; }

        // TestDisk 7.2 src/photorec.c:468-483, 684-693, 717-720, 853-869.
        // Only nonempty files from normal recovery increment
        // the summary. filegen.c preserves the sector stem on metadata renames.
        // Match native shape, not an arbitrary regular file left in the folder.
        static bool NativeBodyName(string name)
        {
            if (name.Length < 8 || (name[0] != 'f' && name[0] != 'F')) return false;
            int i = 1;
            while (i < name.Length && Digit(name[i])) i++;
            return i >= 8 && (i == name.Length || name[i] == '.' || name[i] == '_');
        }

        static bool NativeOutputDirectory(string name)
        {
            if (!name.StartsWith("files.", StringComparison.OrdinalIgnoreCase) || name.Length < 7 ||
                name[6] < '1' || name[6] > '9') return false;
            for (int i = 7; i < name.Length; i++)
                if (!Digit(name[i])) return false;
            return true;
        }

        static CandidateCounts CountCandidates(string directory, CancellationToken cancel, bool verifyBodies)
        {
            var counts = new CandidateCounts();
            foreach (var root in new DirectoryInfo(directory).EnumerateDirectories("files.*"))
            {
                if ((root.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Недопустимое перенаправление результатов PhotoRec.");
                CountDirectory(root, cancel, 0, verifyBodies && NativeOutputDirectory(root.Name), ref counts);
            }
            return counts;
        }

        // PhotoRec writes ordinary directories. Never descend into a junction or
        // count a link as recovered evidence. Enumerate depth first without
        // retaining an unbounded list of candidate paths.
        static void CountDirectory(DirectoryInfo directory, CancellationToken cancel, int depth, bool verifyBodies, ref CandidateCounts counts)
        {
            cancel.ThrowIfCancellationRequested();
            if (depth > 64 || (directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Недопустимое перенаправление или вложенность результатов PhotoRec.");
            foreach (var entry in directory.EnumerateFileSystemInfos())
            {
                cancel.ThrowIfCancellationRequested();
                FileAttributes attributes = entry.Attributes;
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Результат PhotoRec является ссылкой, а не сохранённым файлом.");
                var child = entry as DirectoryInfo;
                if (child != null) CountDirectory(child, cancel, depth + 1, false, ref counts);
                else if (!entry.Name.Equals("report.xml", StringComparison.OrdinalIgnoreCase) &&
                    !entry.Name.EndsWith(".partial", StringComparison.OrdinalIgnoreCase))
                {
                    counts.Saved = checked(counts.Saved + 1);
                    if (verifyBodies && NativeBodyName(entry.Name) && ((FileInfo)entry).Length > 0)
                        counts.SupportingTotal = checked(counts.SupportingTotal + 1);
                }
            }
        }

        static readonly Regex Pass = new Regex(@"^Pass [0-9]+ \(blocksize=[0-9]+\) STATUS_[A-Z0-9_]+$");
        static readonly Regex Total = new Regex(@"^Total: ([0-9]{1,10}) files? found$");
        const int MaximumLogLine = 1024 * 1024;

        // A corrupt native log must not make ReadLine allocate an entire
        // unbounded line. Refuse ambiguous evidence rather than hide a huge
        // or malformed control line; all prior output remains on disk.
        static IEnumerable<string> CompletionLines(string path, CancellationToken cancel)
        {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 8192, FileOptions.SequentialScan))
            using (var reader = new StreamReader(stream, Encoding.UTF8, true, 8192))
            {
                char[] buffer = new char[8192];
                var line = new StringBuilder();
                int read;
                while ((read = reader.Read(buffer, 0, buffer.Length)) > 0)
                {
                    cancel.ThrowIfCancellationRequested();
                    int start = 0;
                    while (start < read)
                    {
                        int newline = Array.IndexOf(buffer, '\n', start, read - start);
                        int end = newline < 0 ? read : newline;
                        if (end - start > MaximumLogLine - line.Length)
                            throw new IOException("Слишком длинная строка в журнале PhotoRec. Полный поиск не подтверждён.");
                        line.Append(buffer, start, end - start);
                        if (newline >= 0)
                        {
                            yield return line.ToString().TrimEnd('\r');
                            line.Length = 0;
                        }
                        start = newline < 0 ? read : newline + 1;
                    }
                }
                if (line.Length > 0) yield return line.ToString().TrimEnd('\r');
            }
        }

        static bool EntryExists(string path)
        {
            try { File.GetAttributes(path); return true; }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
        }

        internal static void VerifyCompletion(string directory, CancellationToken cancel)
        {
            VerifyCompletionAndCount(directory, cancel);
        }

        static int VerifyCompletionAndCount(string directory, CancellationToken cancel)
        {
            string log = RecoveryCatalog.SafeFile(directory, "photorec.log");
            string session = RecoveryCatalog.SafeFile(directory, "photorec.ses");
            if (EntryExists(session) || !File.Exists(log))
                throw new IOException("Поиск PhotoRec прерван. Уже найденные файлы сохранены.");

            bool scanned = false, summarized = false;
            uint declared = 0;
            string last = null;
            foreach (string line in CompletionLines(log, cancel))
            {
                cancel.ThrowIfCancellationRequested();
                if (String.IsNullOrWhiteSpace(line)) continue;
                last = line;
                if (line.StartsWith("Cannot write to file ", StringComparison.Ordinal) ||
                    line.StartsWith("Cannot create file ", StringComparison.Ordinal) ||
                    line.StartsWith("Syntax error ", StringComparison.Ordinal))
                    throw new IOException("PhotoRec сообщил об ошибке. Подробности в photorec.log.");
                if (Pass.IsMatch(line)) { scanned = true; summarized = false; }
                if (line.StartsWith("Total:", StringComparison.Ordinal))
                {
                    Match total = Total.Match(line);
                    if (!total.Success || !UInt32.TryParse(total.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out declared))
                        throw new IOException("Недопустимое число найденных файлов в журнале PhotoRec.");
                    summarized = scanned;
                }
            }
            if (!summarized || last != "PhotoRec exited normally.")
                throw new IOException("Полное завершение поиска не подтверждено журналом PhotoRec.");
            var present = CountCandidates(directory, cancel, true);
            // Keep auxiliary candidates for display, but b (broken), t (embedded
            // JPEG thumbnail), empty and unrelated files cannot stand in for
            // missing native f output. This is a count check, not content proof.
            if ((uint)present.SupportingTotal < declared)
                throw new IOException("В папке PhotoRec меньше непустых основных файлов с именами PhotoRec, чем указано в журнале. Полный поиск не подтверждён; все имеющиеся файлы сохранены.");
            return present.Saved;
        }
    }
}
