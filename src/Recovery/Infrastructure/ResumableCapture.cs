using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace UsbRecovery
{
    public sealed class ResumableRange { public long Offset,Length; }
    public sealed class ResumableCaptureResult
    {
        public string Sha256;
        public long UnreadBytes,ResumedBytes,CopiedBytes;
        public List<ResumableRange> Ranges=new List<ResumableRange>();
    }
    public sealed class CaptureCheckpointInfo
    {
        public string Identity,Status,PartialName;
        public long Size,CompletedBytes;
        public int SectorSize;
    }
    // Source identity is supplied by the caller after opening/verifying the
    // physical device. Samples detect some changes, not arbitrary unsampled
    // writes. The source is never opened for writing or modified here.
    public static class ResumableCapture
    {
        public const int ChunkBytes=4*1024*1024,SampleBytes=4096,MaximumSamples=16,MaximumRetrySectors=4096;
        public const int RetryBlockBytes=64*1024,MaximumRetryBlocks=1024;
        public const int MaximumChunks=262144,MaximumRanges=32768;
        const long MaximumJournalBytes=128L*1024*1024;
        const int MaximumLineBytes=256*1024;
        static readonly Encoding Utf8=new UTF8Encoding(false,true);
        [StructLayout(LayoutKind.Sequential)]struct FileIdentity
        {
            public uint Attributes;public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
            public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
        }
        [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle handle,out FileIdentity info);
        static void RejectAlias(FileStream source,FileStream output)
        {
            if(source==null)return;FileIdentity a,b;
            if(GetFileInformationByHandle(source.SafeFileHandle,out a)&&GetFileInformationByHandle(output.SafeFileHandle,out b)&&a.Volume==b.Volume&&a.IndexHigh==b.IndexHigh&&a.IndexLow==b.IndexLow)throw Error("Рабочий файл совпадает с источником (включая жёсткую ссылку).");
        }
        sealed class Sample { public long Offset;public int Length;public string Sha256; }
        sealed class Chunk
        {
            public string Kind,Sha256;
            public long Offset;
            public int Length;
            public List<ResumableRange> Missing=new List<ResumableRange>();
        }
        sealed class Envelope { public string Payload,Previous,Hash; }
        sealed class Pending { public string OldSha256;public Chunk Next; }
        sealed class Head
        {
            public int Version=1,SectorSize,ChunkSize=ChunkBytes,Records;
            public long Size,CompletedBytes,JournalBytes;
            public string Identity,PartialName,Status,LastHash,Checksum;
            public List<Sample> Samples=new List<Sample>();
            public Pending Pending;
        }
        static JavaScriptSerializer Json(){return new JavaScriptSerializer{MaxJsonLength=8*1024*1024,RecursionLimit=32};}
        static string Hash(byte[] bytes){using(var sha=SHA256.Create())return Hex(sha.ComputeHash(bytes));}
        static string Hex(byte[] bytes){return BitConverter.ToString(bytes).Replace("-","").ToLowerInvariant();}
        static bool Digest(string value){return value!=null&&value.Length==64&&value.All(c=>c>='0'&&c<='9'||c>='a'&&c<='f');}
        static IOException Error(string text){return new IOException(text);}
        static string Canonical(object value)
        {
            var row=value as Dictionary<string,object>;if(row!=null)return "{"+String.Join(",",row.OrderBy(x=>x.Key,StringComparer.Ordinal).Select(x=>Json().Serialize(x.Key)+":"+Canonical(x.Value)))+"}";
            var values=value as object[];if(values!=null)return "["+String.Join(",",values.Select(Canonical))+"]";
            return Json().Serialize(value);
        }
        static string HeaderDigest(Head head){return Hash(Utf8.GetBytes(Canonical(Json().DeserializeObject(Json().Serialize(head)))));}
        static void SafePath(string path)
        {
            string full=Path.GetFullPath(path);
            if(full.StartsWith("\\\\",StringComparison.Ordinal)||full.IndexOf(':',2)>=0)throw Error("Для рабочей копии нужен обычный локальный путь.");
            if(File.Exists(full)&&(File.GetAttributes(full)&FileAttributes.ReparsePoint)!=0)throw Error("Файл-ссылка недопустим для съёма образа.");
            for(var parent=new DirectoryInfo(Path.GetDirectoryName(full));parent!=null;parent=parent.Parent)
                if(parent.Exists&&(parent.Attributes&FileAttributes.ReparsePoint)!=0)throw Error("Перенаправление рабочей папки недопустимо.");
        }
        static string Normalize(string path){SafePath(path);return Path.GetFullPath(path);}
        static bool RetryAtomic(IOException error)
        {
            uint code=unchecked((uint)error.HResult);
            // ReplaceFileW documents 1175 as retaining both original names.
            // 1176/1177 may already move/remove the target and are not retried.
            return code==0x80070020U||code==0x80070021U||code==0x80070497U;
        }
        static void Atomic(string path,string text,CancellationToken cancel=default(CancellationToken))
        {
            cancel.ThrowIfCancellationRequested();path=Normalize(path);
            string temp=Normalize(path+"."+Guid.NewGuid().ToString("N")+".partial");
            bool staged=false,retain=false;
            try{
                byte[] data=Utf8.GetBytes(text);
                using(var file=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                    file.Write(data,0,data.Length);file.Flush(true);
                }
                staged=true;
                for(int attempt=0;;attempt++){
                    cancel.ThrowIfCancellationRequested();SafePath(path);SafePath(temp);
                    try{if(File.Exists(path))File.Replace(temp,path,null);else File.Move(temp,path);return;}
                    catch(IOException error){
                        if(attempt>=3||!RetryAtomic(error)||!File.Exists(temp))throw;
                        // The same flushed file is retried atomically. Readers
                        // may briefly deny delete sharing; never remove the
                        // previous valid checkpoint or use an overwrite copy.
                        if(cancel.WaitHandle.WaitOne(25<<attempt))cancel.ThrowIfCancellationRequested();
                    }
                }
            }catch(IOException error){
                // A failed, fully staged replacement is evidence only. Normal
                // resume reads the named checkpoint, never this GUID partial.
                retain=staged;if(staged)error.Data["AtomicCheckpointWriteFailed"]=true;throw;
            }finally{if(!retain&&File.Exists(temp)){SafePath(temp);File.Delete(temp);}}
        }
        static void SaveHead(string file,Head head)
        {
            SaveHeadCancellable(file,head,CancellationToken.None);
        }
        static void SaveHeadCancellable(string file,Head head,CancellationToken cancel)
        {
            head.Checksum=null;head.Checksum=HeaderDigest(head);Atomic(file,Json().Serialize(head),cancel);
        }
        static Head Load(string file)
        {
            SafePath(file);if(!File.Exists(file)||new FileInfo(file).Length>2L*1024*1024)throw Error("Контрольная точка отсутствует или слишком велика.");
            try{
                var head=Json().Deserialize<Head>(File.ReadAllText(file,Utf8));
                if(head==null||!Digest(head.Checksum))throw Error("Контрольная точка повреждена.");string expected=head.Checksum;head.Checksum=null;string actual=HeaderDigest(head);head.Checksum=expected;
                if(actual!=expected||head.Version!=1||head.ChunkSize!=ChunkBytes||String.IsNullOrWhiteSpace(head.Identity)||head.Identity.Length>4096||String.IsNullOrEmpty(head.PartialName)||Path.GetFileName(head.PartialName)!=head.PartialName||head.Size<=0||head.SectorSize<512||head.SectorSize>4096||(head.SectorSize&(head.SectorSize-1))!=0||head.Size%head.SectorSize!=0||head.Size>(long)MaximumChunks*ChunkBytes||head.CompletedBytes<0||head.CompletedBytes>head.Size||head.CompletedBytes!=head.Size&&head.CompletedBytes%ChunkBytes!=0||head.JournalBytes<0||head.JournalBytes>MaximumJournalBytes||head.Records<0||head.Records>MaximumChunks*2||!Digest(head.LastHash)||head.Samples==null||head.Samples.Count>MaximumSamples)throw Error("Контрольная точка не прошла проверку структуры.");
                if(!new[]{"copying","retrying","cancelled","incomplete","complete","complete_with_read_errors"}.Contains(head.Status))throw Error("Неизвестное состояние съёма.");
                foreach(var sample in head.Samples)if(sample==null||sample.Offset<0||sample.Offset>head.Size-sample.Length||sample.Offset%head.SectorSize!=0||sample.Length<=0||sample.Length>SampleBytes||sample.Length%head.SectorSize!=0||sample.Sha256!=null&&!Digest(sample.Sha256))throw Error("Некорректные отпечатки источника.");
                return head;
            }catch(ArgumentException){throw Error("Не удалось прочитать контрольную точку.");}catch(InvalidOperationException){throw Error("Не удалось прочитать контрольную точку.");}
        }
        public static CaptureCheckpointInfo Inspect(string checkpoint)
        {
            var head=Load(checkpoint);return new CaptureCheckpointInfo{Identity=head.Identity,Status=head.Status,PartialName=head.PartialName,Size=head.Size,SectorSize=head.SectorSize,CompletedBytes=head.CompletedBytes};
        }
        public static ResumableCaptureResult VerifyCompletedImage(string checkpoint,string image,CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();checkpoint=Normalize(checkpoint);image=Normalize(image);var head=Load(checkpoint);
            if(head.CompletedBytes!=head.Size||head.Pending!=null||head.Status!="complete"&&head.Status!="complete_with_read_errors")throw Error("Контрольная точка не подтверждает завершённый съём.");
            var chunks=Replay(Normalize(checkpoint+".chunks.jsonl"),head,cancel);var gaps=Merge(chunks.Values.SelectMany(x=>x.Missing));
            if((gaps.Count>0)!=(head.Status=="complete_with_read_errors"))throw Error("Состояние съёма не соответствует карте ошибок.");
            string digest;using(var file=new FileStream(image,FileMode.Open,FileAccess.Read,FileShare.Read))using(var sha=SHA256.Create()){
                if(file.Length!=head.Size)throw Error("Завершённый образ имеет другой размер.");
                foreach(var chunk in chunks.Values){cancel.ThrowIfCancellationRequested();byte[] bytes=Bytes(file,chunk,cancel);if(Hash(bytes)!=chunk.Sha256)throw Error("Блок завершённого образа изменён. Продолжение не подтверждено.");sha.TransformBlock(bytes,0,bytes.Length,null,0);}
                cancel.ThrowIfCancellationRequested();sha.TransformFinalBlock(new byte[0],0,0);digest=Hex(sha.Hash);
            }
            return new ResumableCaptureResult{Sha256=digest,UnreadBytes=gaps.Sum(x=>x.Length),ResumedBytes=head.CompletedBytes,CopiedBytes=head.CompletedBytes,Ranges=gaps};
        }
        static bool Read(Stream source,long offset,byte[] bytes,int start,int count,int sector,CancellationToken cancel)
        {
            try{
                source.Position=offset;int done=0;while(done<count){cancel.ThrowIfCancellationRequested();int n=source.Read(bytes,start+done,count-done);if(n==0)throw new EndOfStreamException("Источник перестал отдавать данные; неполная копия сохранена.");if(n%sector!=0)throw new EndOfStreamException("Источник вернул неполный сектор.");done+=n;}return true;
            }catch(EndOfStreamException){throw;}catch(IOException){return false;}
        }
        static void Available(Func<bool> available)
        {
            if(available!=null&&!available())throw Error("Источник отключился или изменился. Неполная копия и контрольная точка сохранены.");
        }
        static List<Sample> Samples(Stream source,long size,int sector,bool tolerate,CancellationToken cancel,Func<bool> available)
        {
            var result=new List<Sample>();int length=(int)Math.Min(SampleBytes,size);
            for(int i=0;i<MaximumSamples;i++){
                cancel.ThrowIfCancellationRequested();long offset=((size-length)*i/(MaximumSamples-1))/SampleBytes*SampleBytes;if(result.Any(x=>x.Offset==offset))continue;
                byte[] bytes=new byte[length];bool ok=Read(source,offset,bytes,0,length,sector,cancel);if(!ok){Available(available);if(!tolerate)throw Error("Не удалось прочитать контрольный участок источника.");}
                result.Add(new Sample{Offset=offset,Length=length,Sha256=ok?Hash(bytes):null});
            }
            return result;
        }
        static void CheckCapturedSamples(Head head,Chunk chunk,byte[] bytes)
        {
            foreach(var sample in head.Samples){
                if(sample.Offset<chunk.Offset||sample.Offset+sample.Length>chunk.Offset+chunk.Length||chunk.Missing.Any(x=>sample.Offset<x.Offset+x.Length&&x.Offset<sample.Offset+sample.Length))continue;
                var captured=new byte[sample.Length];Buffer.BlockCopy(bytes,(int)(sample.Offset-chunk.Offset),captured,0,captured.Length);string digest=Hash(captured);
                if(sample.Sha256!=null&&sample.Sha256!=digest)throw Error("Контрольный участок источника изменился во время съёма. Смешанная копия не публикуется.");
                sample.Sha256=digest;
            }
        }
        static void VerifySamples(Stream source,Head head,CancellationToken cancel,Func<bool> available)
        {
            int verified=0;
            foreach(var sample in head.Samples){
                cancel.ThrowIfCancellationRequested();if(sample.Sha256==null)continue;
                byte[] bytes=new byte[sample.Length];if(!Read(source,sample.Offset,bytes,0,bytes.Length,head.SectorSize,cancel)){Available(available);throw Error("Ранее прочитанный контрольный участок больше не доступен. Возобновление не подтверждено.");}
                if(Hash(bytes)!=sample.Sha256)throw Error("Содержимое контрольного участка источника изменилось. Старую и новую копии нельзя объединять.");verified++;
            }
            if(verified==0)throw Error("Нет сохранённых читаемых отпечатков источника. Безопасное возобновление не подтверждено; начни отдельную копию.");
            Available(available);
        }
        static List<ResumableRange> Merge(IEnumerable<ResumableRange> ranges)
        {
            var result=new List<ResumableRange>();foreach(var row in ranges.OrderBy(x=>x.Offset)){
                if(result.Count==0||result[result.Count-1].Offset+result[result.Count-1].Length<row.Offset)result.Add(new ResumableRange{Offset=row.Offset,Length=row.Length});
                else{var last=result[result.Count-1];last.Length=Math.Max(last.Offset+last.Length,row.Offset+row.Length)-last.Offset;}
            }
            if(result.Count>MaximumRanges)throw Error("Достигнут предел карты ошибок. Частичная копия сохранена.");return result;
        }
        static void ValidateChunk(Chunk chunk,Head head)
        {
            if(chunk==null||chunk.Offset<0||chunk.Offset>=head.Size||chunk.Offset%ChunkBytes!=0||chunk.Length!=Math.Min(ChunkBytes,head.Size-chunk.Offset)||!Digest(chunk.Sha256)||chunk.Missing==null||chunk.Missing.Count>MaximumRetrySectors+64)throw Error("Запись журнала повреждена.");
            long previous=chunk.Offset;foreach(var gap in chunk.Missing){if(gap==null||gap.Offset<previous||gap.Offset<chunk.Offset||gap.Length<=0||gap.Offset>chunk.Offset+chunk.Length-gap.Length||gap.Offset%head.SectorSize!=0||gap.Length%head.SectorSize!=0)throw Error("Некорректная карта пропусков журнала.");previous=gap.Offset+gap.Length;}
        }
        static string Line(FileStream stream,long limit)
        {
            using(var bytes=new MemoryStream()){
                while(stream.Position<limit){int b=stream.ReadByte();if(b<0)throw Error("Журнал съёма обрезан.");if(b==10)return Utf8.GetString(bytes.ToArray());if(bytes.Length>=MaximumLineBytes)throw Error("Слишком большая запись журнала.");bytes.WriteByte((byte)b);}
                throw Error("Незавершённая запись в подтверждённой части журнала.");
            }
        }
        static SortedDictionary<long,Chunk> Replay(string journal,Head head,CancellationToken cancel)
        {
            var chunks=new SortedDictionary<long,Chunk>();long copied=0;int records=0;string previous=new string('0',64);
            using(var input=new FileStream(journal,FileMode.Open,FileAccess.Read,FileShare.Read)){
                if(input.Length<head.JournalBytes)throw Error("Подтверждённая часть журнала отсутствует.");
                while(input.Position<head.JournalBytes){cancel.ThrowIfCancellationRequested();Envelope envelope;Chunk chunk;
                    try{envelope=Json().Deserialize<Envelope>(Line(input,head.JournalBytes));if(envelope==null||envelope.Previous!=previous||envelope.Payload==null||envelope.Hash!=Hash(Utf8.GetBytes(previous+"\n"+envelope.Payload)))throw Error("Цепочка контрольных сумм журнала не совпала.");chunk=Json().Deserialize<Chunk>(envelope.Payload);}
                    catch(ArgumentException){throw Error("Журнал съёма повреждён.");}catch(InvalidOperationException){throw Error("Журнал съёма повреждён.");}
                    ValidateChunk(chunk,head);
                    if(chunk.Kind=="copy"){
                        if(chunk.Offset!=copied||chunks.ContainsKey(chunk.Offset))throw Error("Порядок скопированных блоков не подтверждён.");copied+=chunk.Length;
                    }else if(chunk.Kind=="repair"){
                        Chunk old;if(!chunks.TryGetValue(chunk.Offset,out old)||!Subset(chunk.Missing,old.Missing))throw Error("Повторное чтение изменило неподтверждённые диапазоны.");
                    }else throw Error("Неизвестный тип записи журнала.");
                    chunks[chunk.Offset]=chunk;previous=envelope.Hash;if(++records>MaximumChunks*2)throw Error("Слишком большой журнал.");
                }
            }
            if(copied!=head.CompletedBytes||records!=head.Records||previous!=head.LastHash)throw Error("Журнал не соответствует контрольной точке.");return chunks;
        }
        static bool Subset(IEnumerable<ResumableRange> small,IList<ResumableRange> big)
        {
            // Both maps passed ValidateChunk: ordered, non-overlapping ranges
            // inside a single aligned chunk. Use a monotone cursor, not a
            // quadratic scan of the old map for every remaining interval.
            int previous=0;
            foreach(var range in small){
                while(previous<big.Count&&big[previous].Offset+big[previous].Length<=range.Offset)previous++;
                if(previous==big.Count||range.Offset<big[previous].Offset||range.Offset+range.Length>big[previous].Offset+big[previous].Length)return false;
            }
            return true;
        }
        static byte[] Bytes(FileStream output,Chunk chunk,CancellationToken cancel)
        {
            var bytes=new byte[chunk.Length];output.Position=chunk.Offset;int at=0;while(at<bytes.Length){cancel.ThrowIfCancellationRequested();int n=output.Read(bytes,at,bytes.Length-at);if(n==0)throw Error("Рабочая копия обрезана.");at+=n;}return bytes;
        }
        static byte[] PrepareCommit(Head head,Chunk chunk,out string digest)
        {
            if(head.Records>=MaximumChunks*2)throw Error("Достигнут предел журнала.");
            string payload=Json().Serialize(chunk);digest=Hash(Utf8.GetBytes(head.LastHash+"\n"+payload));byte[] bytes=Utf8.GetBytes(Json().Serialize(new Envelope{Payload=payload,Previous=head.LastHash,Hash=digest})+"\n");
            if(bytes.Length>MaximumLineBytes||head.JournalBytes>MaximumJournalBytes-bytes.Length)throw Error("Достигнут предел размера журнала.");
            return bytes;
        }
        static void Commit(FileStream journal,Head head,Chunk chunk)
        {
            string digest;byte[] bytes=PrepareCommit(head,chunk,out digest);
            journal.Position=head.JournalBytes;journal.Write(bytes,0,bytes.Length);journal.Flush(true);head.JournalBytes+=bytes.Length;head.LastHash=digest;head.Records++;
            if(chunk.Kind=="copy")head.CompletedBytes+=chunk.Length;
        }
        // Give every range a first probe when the budget permits, then share
        // remaining probes proportionally. When there are too many ranges,
        // sample the ordered range positions across the *whole* image.
        // Only O(number of journal ranges) memory; never expand sector lists.
        static int[] RetryQuotas(IList<ResumableRange> ranges,Func<ResumableRange,long> units,int limit)
        {
            var quotas=new int[ranges.Count];long capacity=0;int active=0;
            foreach(var range in ranges){long count=units(range);capacity+=count;if(count>0)active++;}
            if(limit<=0||active==0)return quotas;
            if(active>limit){
                int ordinal=0,selected=0;
                for(int i=0;i<ranges.Count&&selected<limit;i++)if(units(ranges[i])>0){
                    if(ordinal==ProbeIndex(active,limit,selected)){quotas[i]=1;selected++;}
                    ordinal++;
                }
                return quotas;
            }
            long total=capacity-active,apportioned=0,cumulative=0;int rest=(int)Math.Min(limit-active,total);
            for(int i=0;i<ranges.Count;i++){
                long count=units(ranges[i]);if(count==0)continue;
                cumulative+=count-1;
                long allocation=total==0?0:cumulative*rest/total;
                quotas[i]=1+(int)(allocation-apportioned);apportioned=allocation;
            }
            return quotas;
        }
        static long ProbeIndex(long units,int quota,int index)
        {
            return quota==1?units/2:index*(units-1)/(quota-1);
        }
        static long RetryBlockCount(ResumableRange range,int sector)
        {
            // Single sectors are reserved for the sector-probe budget.
            return range.Length/RetryBlockBytes+(range.Length%RetryBlockBytes>sector?1:0);
        }
        static List<ResumableRange> ExceptRecovered(ResumableRange range,IList<ResumableRange> recovered)
        {
            var missing=new List<ResumableRange>();long cursor=range.Offset,end=range.Offset+range.Length;
            foreach(var row in recovered){
                if(cursor<row.Offset)missing.Add(new ResumableRange{Offset=cursor,Length=row.Offset-cursor});
                cursor=row.Offset+row.Length;
            }
            if(cursor<end)missing.Add(new ResumableRange{Offset=cursor,Length=end-cursor});
            return missing;
        }
        static bool RetryRange(Stream source,ResumableRange gap,int sector,int coarse,int fine,byte[] buffer,int chunkOffset,
            byte[] scratch,CancellationToken cancel,Func<bool> available,List<ResumableRange> missing)
        {
            bool changed=false;var recovered=new List<ResumableRange>();
            for(int index=0;index<coarse;index++){
                long at=gap.Offset+ProbeIndex(RetryBlockCount(gap,sector),coarse,index)*RetryBlockBytes;
                int count=(int)Math.Min(RetryBlockBytes,gap.Offset+gap.Length-at);
                if(Read(source,at,scratch,0,count,sector,cancel)){
                    Buffer.BlockCopy(scratch,0,buffer,(int)(at-gap.Offset)+chunkOffset,count);
                    recovered.Add(new ResumableRange{Offset=at,Length=count});changed=true;
                }else Available(available);
            }
            var remaining=ExceptRecovered(gap,recovered);
            var fineQuotas=RetryQuotas(remaining,x=>x.Length/sector,fine);
            for(int i=0;i<remaining.Count;i++){
                var span=remaining[i];recovered.Clear();
                for(int index=0;index<fineQuotas[i];index++){
                    long at=span.Offset+ProbeIndex(span.Length/sector,fineQuotas[i],index)*sector;
                    if(Read(source,at,scratch,0,sector,sector,cancel)){
                        Buffer.BlockCopy(scratch,0,buffer,(int)(at-gap.Offset)+chunkOffset,sector);
                        recovered.Add(new ResumableRange{Offset=at,Length=sector});changed=true;
                    }else Available(available);
                }
                missing.AddRange(ExceptRecovered(span,recovered));
            }
            return changed;
        }
        static void Map(string path,Head head,List<ResumableRange> gaps,CancellationToken cancel)
        {
            Atomic(path,Json().Serialize(new{status=head.Status,size=head.Size,copied=head.CompletedBytes,unreadBytes=gaps.Sum(x=>x.Length),ranges=gaps,sourceIdentitySha256=Hash(Utf8.GetBytes(head.Identity)),note="Unread ranges are zero-filled placeholders. Source is never written. Resume verifies completed output hashes and sampled source fingerprints; arbitrary unsampled source changes cannot be detected."}),cancel);
        }
        static void Persist(string checkpoint,string map,Head head,List<ResumableRange> gaps,CancellationToken cancel=default(CancellationToken)){SaveHeadCancellable(checkpoint,head,cancel);Map(map,head,gaps,cancel);}
        static void Write(FileStream output,long offset,byte[] bytes){output.Position=offset;output.Write(bytes,0,bytes.Length);output.Flush(true);}
        // All remaining gaps were validated to be a subset of the previous
        // sorted map. This difference is the exact set of source bytes newly
        // acquired by the interrupted transaction; captured and still-missing
        // bytes are deliberately not reread here.
        static IEnumerable<ResumableRange> RepairedRanges(IList<ResumableRange> before,IList<ResumableRange> after)
        {
            int index=0;
            foreach(var range in before){
                long at=range.Offset,end=range.Offset+range.Length;
                while(index<after.Count&&after[index].Offset<end){
                    var missing=after[index++];
                    if(at<missing.Offset)yield return new ResumableRange{Offset=at,Length=missing.Offset-at};
                    at=missing.Offset+missing.Length;
                }
                if(at<end)yield return new ResumableRange{Offset=at,Length=end-at};
            }
        }
        static void CompareRepairedBytes(byte[] actual,int length,byte[] expected,int offset)
        {
            for(int index=0;index<length;index++)
                if(actual[index]!=expected[offset+index])throw Error("Источник изменился при повторном чтении.");
        }
        static void VerifyRepairedRanges(Stream source,Chunk old,Chunk next,byte[] bytes,int sector,
            CancellationToken cancel,Func<bool> available)
        {
            var scratch=new byte[RetryBlockBytes];
            foreach(var range in RepairedRanges(old.Missing,next.Missing))
                for(long at=range.Offset;at<range.Offset+range.Length;){
                    cancel.ThrowIfCancellationRequested();
                    int count=(int)Math.Min(RetryBlockBytes,range.Offset+range.Length-at);
                    if(Read(source,at,scratch,0,count,sector,cancel))
                        CompareRepairedBytes(scratch,count,bytes,(int)(at-old.Offset));
                    else{
                        Available(available);
                        if(count==sector)throw Error("Новый фрагмент повторного чтения больше не доступен.");
                        // A coarse I/O error (even following a short, aligned
                        // read) cannot authorize any bytes. Re-read the entire
                        // group sector by sector as in the previous protocol.
                        for(int within=0;within<count;within+=sector){
                            if(!Read(source,at+within,scratch,0,sector,sector,cancel)){
                                Available(available);throw Error("Новый фрагмент повторного чтения больше не доступен.");
                            }
                            CompareRepairedBytes(scratch,sector,bytes,(int)(at-old.Offset)+within);
                        }
                    }
                    at+=count;
                }
            cancel.ThrowIfCancellationRequested();
        }
        static void RestorePending(Stream source,FileStream output,FileStream journal,Head head,SortedDictionary<long,Chunk> chunks,string patch,string checkpoint,string map,CancellationToken cancel,Func<bool> available)
        {
            var pending=head.Pending;if(pending==null)return;Chunk old;ValidateChunk(pending.Next,head);
            if(pending.Next.Kind!="repair"||!chunks.TryGetValue(pending.Next.Offset,out old)||pending.OldSha256!=old.Sha256||!Subset(pending.Next.Missing,old.Missing)||!File.Exists(patch)||new FileInfo(patch).Length!=old.Length)throw Error("Незавершённое повторное чтение не прошло проверку.");
            byte[] bytes=File.ReadAllBytes(patch);if(Hash(bytes)!=pending.Next.Sha256)throw Error("Временный блок повторного чтения изменён.");
            byte[] original=(byte[])bytes.Clone();foreach(var gap in old.Missing)Array.Clear(original,(int)(gap.Offset-old.Offset),(int)gap.Length);
            if(Hash(original)!=old.Sha256)throw Error("Временный блок изменяет уже подтверждённые данные.");
            // Still-unknown bytes must remain explicit zero placeholders.
            // Clearing all old gap bytes for the old hash is not sufficient
            // proof of this separate invariant.
            foreach(var gap in pending.Next.Missing){
                cancel.ThrowIfCancellationRequested();
                for(int at=(int)(gap.Offset-old.Offset),end=at+(int)gap.Length;at<end;at++)
                    if(bytes[at]!=0)throw Error("Временный блок подменяет непрочитанные байты ненулевыми данными.");
            }
            // Verify newly repaired source bytes before committing a pending
            // transaction left by an interrupted process.
            VerifyRepairedRanges(source,old,pending.Next,bytes,head.SectorSize,cancel,available);
            string prospectiveDigest;PrepareCommit(head,pending.Next,out prospectiveDigest);
            var nextGaps=Merge(chunks.Values.Where(x=>x.Offset!=old.Offset).SelectMany(x=>x.Missing).Concat(pending.Next.Missing));
            CheckCapturedSamples(head,pending.Next,bytes);cancel.ThrowIfCancellationRequested();Write(output,old.Offset,bytes);Commit(journal,head,pending.Next);chunks[old.Offset]=pending.Next;head.Pending=null;Persist(checkpoint,map,head,nextGaps,cancel);File.Delete(patch);
        }
        public static ResumableCaptureResult Copy(Stream source,string partial,long size,int sector,string identity,string checkpoint,string map,CancellationToken cancel,Action<long,long> progress,Func<bool> available,bool resume=false,bool tolerateErrors=false,bool retryUnread=true)
        {
            cancel.ThrowIfCancellationRequested();if(source==null||!source.CanRead||!source.CanSeek||size<=0||sector<512||sector>4096||(sector&(sector-1))!=0||size%sector!=0||size>(long)MaximumChunks*ChunkBytes||String.IsNullOrWhiteSpace(identity)||identity.Length>4096)throw Error("Некорректные параметры возобновляемого съёма.");
            partial=Normalize(partial);checkpoint=Normalize(checkpoint);map=Normalize(map);string journalPath=Normalize(checkpoint+".chunks.jsonl"),patch=Normalize(checkpoint+".repair.partial");
            var paths=new[]{partial,checkpoint,map,journalPath,patch};if(paths.Distinct(StringComparer.OrdinalIgnoreCase).Count()!=paths.Length||paths.Any(x=>!String.Equals(Path.GetDirectoryName(x),Path.GetDirectoryName(partial),StringComparison.OrdinalIgnoreCase)))throw Error("Копия и контрольные файлы должны иметь разные имена в одной локальной папке.");
            var fileSource=source as FileStream;if(fileSource!=null){string sourcePath=Path.GetFullPath(fileSource.Name);if(paths.Any(x=>String.Equals(x,sourcePath,StringComparison.OrdinalIgnoreCase)))throw Error("Рабочий файл не может совпадать с источником.");}
            if(fileSource!=null)foreach(string path in paths.Where(File.Exists))using(var existing=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite))RejectAlias(fileSource,existing);
            // Device enumeration is expensive. Failed sector probes reuse a
            // one-second availability check; block failures and finalization
            // still perform an immediate identity/disconnect check.
            Func<bool> immediateAvailable=available;
            if(available!=null){var clock=System.Diagnostics.Stopwatch.StartNew();long last=-1000;bool cached=true;available=()=>{if(clock.ElapsedMilliseconds-last>=1000){cached=immediateAvailable();last=clock.ElapsedMilliseconds;}return cached;};}
            Head head;SortedDictionary<long,Chunk> chunks;
            if(resume){
                head=Load(checkpoint);if(head.Identity!=identity||head.Size!=size||head.SectorSize!=sector||!String.Equals(head.PartialName,Path.GetFileName(partial),StringComparison.OrdinalIgnoreCase))throw Error("Контрольная точка принадлежит другому носителю или размеру.");
                chunks=Replay(journalPath,head,cancel);VerifySamples(source,head,cancel,available);
            }else{
                if(paths.Any(x=>File.Exists(x)||Directory.Exists(x)))throw Error("Рабочие файлы уже существуют. Выбери возобновление или новую папку.");
                head=new Head{Identity=identity,Size=size,SectorSize=sector,PartialName=Path.GetFileName(partial),Status="copying",LastHash=new string('0',64),Samples=Samples(source,size,sector,tolerateErrors,cancel,available)};
                chunks=new SortedDictionary<long,Chunk>();
            }
            long resumed=head.CompletedBytes;var gaps=Merge(chunks.Values.SelectMany(x=>x.Missing));bool verified=false;
            using(var output=new FileStream(partial,resume?FileMode.Open:FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Read))
            using(var journal=new FileStream(journalPath,resume?FileMode.Open:FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Read)){
                RejectAlias(fileSource,output);RejectAlias(fileSource,journal);
                if(resume){
                    if(output.Length<head.CompletedBytes)throw Error("Рабочая копия короче подтверждённой части.");
                    foreach(var chunk in chunks.Values){cancel.ThrowIfCancellationRequested();if(head.Pending!=null&&head.Pending.Next!=null&&chunk.Offset==head.Pending.Next.Offset)continue;if(Hash(Bytes(output,chunk,cancel))!=chunk.Sha256)throw Error("Подтверждённый блок рабочей копии изменён. Возобновление остановлено.");}
                    // Uncommitted trailing data is never treated as completed.
                    journal.SetLength(head.JournalBytes);output.SetLength(head.CompletedBytes);RestorePending(source,output,journal,head,chunks,patch,checkpoint,map,cancel,available);
                    if(head.Pending==null&&File.Exists(patch))File.Delete(patch);
                    gaps=Merge(chunks.Values.SelectMany(x=>x.Missing));
                }
                verified=true;head.Status="copying";Persist(checkpoint,map,head,gaps,cancel);
                try{
                    if(progress!=null)progress(head.CompletedBytes,size);
                    while(head.CompletedBytes<size){
                        cancel.ThrowIfCancellationRequested();long at=head.CompletedBytes;int count=(int)Math.Min(ChunkBytes,size-at);byte[] buffer=new byte[count];var missing=new List<ResumableRange>();
                        if(!Read(source,at,buffer,0,count,sector,cancel)){
                            Available(immediateAvailable);if(!tolerateErrors)throw Error("Ошибка чтения. Копия и контрольная точка сохранены для возобновления.");
                            for(int p=0;p<count;p+=65536){cancel.ThrowIfCancellationRequested();int n=Math.Min(65536,count-p);if(Read(source,at+p,buffer,p,n,sector,cancel))continue;Available(available);Array.Clear(buffer,p,n);missing.Add(new ResumableRange{Offset=at+p,Length=n});}
                        }
                        var chunk=new Chunk{Kind="copy",Offset=at,Length=count,Sha256=Hash(buffer),Missing=Merge(missing)};var newGaps=Merge(gaps.Concat(chunk.Missing));
                        CheckCapturedSamples(head,chunk,buffer);Write(output,at,buffer);Commit(journal,head,chunk);chunks[at]=chunk;gaps=newGaps;Persist(checkpoint,map,head,gaps,cancel);if(progress!=null)progress(head.CompletedBytes,size);
                    }
                    if(tolerateErrors&&retryUnread&&gaps.Count>0){
                        head.Status="retrying";Persist(checkpoint,map,head,gaps,cancel);
                        var pendingChunks=chunks.Values.Where(x=>x.Missing.Count>0).ToList();
                        var ranges=pendingChunks.SelectMany(x=>x.Missing).ToList();
                        var coarse=RetryQuotas(ranges,x=>RetryBlockCount(x,sector),MaximumRetryBlocks);
                        var fine=RetryQuotas(ranges,x=>x.Length/sector,MaximumRetrySectors);
                        int ordinal=0;var scratch=new byte[RetryBlockBytes];
                        foreach(var old in pendingChunks){
                            cancel.ThrowIfCancellationRequested();
                            if(!Enumerable.Range(ordinal,old.Missing.Count).Any(x=>coarse[x]>0||fine[x]>0)){ordinal+=old.Missing.Count;continue;}
                            Available(immediateAvailable);byte[] buffer=Bytes(output,old,cancel);var missing=new List<ResumableRange>();bool changed=false;
                            foreach(var gap in old.Missing){
                                cancel.ThrowIfCancellationRequested();
                                changed|=RetryRange(source,gap,sector,coarse[ordinal],fine[ordinal],buffer,(int)(gap.Offset-old.Offset),scratch,cancel,available,missing);
                                ordinal++;
                            }
                            if(!changed)continue;
                            var next=new Chunk{Kind="repair",Offset=old.Offset,Length=old.Length,Sha256=Hash(buffer),Missing=Merge(missing)};var nextGaps=Merge(chunks.Values.Where(x=>x.Offset!=old.Offset).SelectMany(x=>x.Missing).Concat(next.Missing));
                            // Never create a staged repair that cannot be replayed:
                            // preflight its structure and journal space before writing.
                            string prospectiveDigest;ValidateChunk(next,head);PrepareCommit(head,next,out prospectiveDigest);Available(immediateAvailable);cancel.ThrowIfCancellationRequested();
                            CheckCapturedSamples(head,next,buffer);using(var staged=new FileStream(patch,FileMode.CreateNew,FileAccess.Write,FileShare.None)){staged.Write(buffer,0,buffer.Length);staged.Flush(true);}
                            head.Pending=new Pending{OldSha256=old.Sha256,Next=next};SaveHeadCancellable(checkpoint,head,cancel);Write(output,old.Offset,buffer);Commit(journal,head,next);chunks[old.Offset]=next;gaps=nextGaps;head.Pending=null;Persist(checkpoint,map,head,gaps,cancel);File.Delete(patch);if(progress!=null)progress(size,size);
                        }
                    }
                    cancel.ThrowIfCancellationRequested();output.Position=0;string digest;using(var sha=SHA256.Create()){
                        byte[] block=new byte[ChunkBytes];long total=0;int n;while((n=output.Read(block,0,block.Length))>0){cancel.ThrowIfCancellationRequested();sha.TransformBlock(block,0,n,null,0);total+=n;}if(total!=size)throw Error("Размер рабочей копии изменился.");sha.TransformFinalBlock(new byte[0],0,0);digest=Hex(sha.Hash);
                    }
                    Available(immediateAvailable);head.Status=gaps.Count==0?"complete":"complete_with_read_errors";Persist(checkpoint,map,head,gaps,cancel);return new ResumableCaptureResult{Sha256=digest,UnreadBytes=gaps.Sum(x=>x.Length),ResumedBytes=resumed,CopiedBytes=head.CompletedBytes,Ranges=gaps};
                }catch(OperationCanceledException error){
                    head.Status="cancelled";
                    if(verified)try{Persist(checkpoint,map,head,gaps);}
                    catch(IOException){error.Data["CheckpointStatusNotSaved"]=true;}
                    catch(UnauthorizedAccessException){error.Data["CheckpointStatusNotSaved"]=true;}
                    throw;
                }catch(Exception error){
                    head.Status="incomplete";
                    // Do not turn a failed atomic replacement into a second
                    // write through the status-saving path. In particular,
                    // Windows 1176/1177 may have changed the file names.
                    if(verified&&!(error is IOException&&error.Data.Contains("AtomicCheckpointWriteFailed"))){
                        try{Persist(checkpoint,map,head,gaps);}
                        catch(IOException){error.Data["CheckpointStatusNotSaved"]=true;}
                        catch(UnauthorizedAccessException){error.Data["CheckpointStatusNotSaved"]=true;}
                    }
                    throw;
                }
            }
        }
    }
}
