using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using UsbRecovery;

// Independent contract vectors, metadata only. No payload files, devices,
// backups, resumption, or calls to a recovery session.
internal static class CatalogSegmentManifestHoldoutTests
{
    const int RecordBytes = 236;
    const int Rows = 100000;
    const long InputMax = 256L * 1024 * 1024;
    const long StoreMax = 512L * 1024 * 1024;
    const long PayloadMax = 4L * 1024 * 1024;
    const int SegmentRows = 256;
    static readonly string G = Octets(0), F = Octets(32), R = Octets(64), T = Octets(96);
    static readonly string Zero = new String('0',64);
    // Golden digests from independent Python struct.pack('<8siiiiqqqqiqq')
    // + bytes(range(128)) + previous digest (zero for genesis).
    const string Expected0 = "eaf73e8156e1029ab21e01aeb7ddf719cb51b5c6feeb856cc37a1918fb214237";
    const string Expected1 = "f0089698008d7312408d1b5554d45bd52d3891ec4e1268bd1cbb3205d126c253";
    const string Golden1 =
        "55524341545345470100000001000000020000000300000045010000000000007903000000000000db040000000000000b0600000000000005000000de070000000000000e0a000000000000" +
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" +
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" +
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f" +
        Expected0;
    static int checks, rejects;

    static string Octets(int start)
    {
        return String.Concat(Enumerable.Range(start, 32).Select(x => ((byte)x).ToString("x2")));
    }

    static string Hex(byte[] data)
    { return BitConverter.ToString(data).Replace("-", "").ToLowerInvariant(); }
    static string Hash(byte[] data)
    { using (var h = SHA256.Create()) return Hex(h.ComputeHash(data)); }

    static byte[] Bytes(string hex)
    {
        byte[] b = new byte[hex.Length/2];
        for (int i=0; i<b.Length; i++) b[i]=Convert.ToByte(hex.Substring(2*i,2),16);
        return b;
    }

    static void Check(bool yes,string label)
    { if (!yes) throw new Exception("CHECK FAILED: "+label); ++checks; }
    static void Reject(Action action,string label)
    {
        try { action(); }
        catch (InvalidDataException) { ++checks; ++rejects; return; }
        catch (ArgumentException) { ++checks; ++rejects; return; }
        throw new Exception("EXPECTED REJECTION: "+label);
    }

    static void LE(byte[] bytes,int offset,long value,int n)
    {
        ulong bits = unchecked((ulong)value);
        for (int i=0;i<n;++i) bytes[offset+i]=(byte)(bits >> (8*i));
    }

    // Independent wire construction deliberately permits malformed fields.
    static byte[] MakeBytes(int seq,int first,int count,long start,long end,long payload,long size,
        int rows,long totalPayload,long totalFile,string generation,string file,string raw,string typed,string previous)
    {
        byte[] b = new byte[RecordBytes];
        Buffer.BlockCopy(System.Text.Encoding.ASCII.GetBytes("URCATSEG"),0,b,0,8);
        LE(b,8,1,4); LE(b,12,seq,4); LE(b,16,first,4); LE(b,20,count,4);
        LE(b,24,start,8); LE(b,32,end,8); LE(b,40,payload,8); LE(b,48,size,8);
        LE(b,56,rows,4); LE(b,60,totalPayload,8); LE(b,68,totalFile,8);
        Buffer.BlockCopy(Bytes(generation+file+raw+typed+previous),0,b,76,160);
        return b;
    }
    static long Size(int count,long payload)
    { return 160L+48L*count+payload; }
    static CatalogSegmentManifest Create(int seq,int ordinal,int count,long start,long end,long p,CatalogSegmentManifest prev)
    { return CatalogSegmentManifest.Create(G,seq,ordinal,count,start,end,p,Size(count,p),F,R,T,prev); }
    static CatalogSegmentManifest Genesis()
    { return Create(0,0,2,43,317,771,null); }
    static CatalogSegmentManifest Second(CatalogSegmentManifest a)
    { return Create(1,2,3,325,889,1243,a); }
    static void Verify(CatalogSegmentManifest p,CatalogSegmentManifest c,long size)
    { CatalogSegmentManifest.ValidateNext(G,size,p,c); }
    static byte[] GenesisWire()
    { return MakeBytes(0,0,2,43,317,771,1027,2,771,1027,G,F,R,T,Zero); }
    static byte[] SecondWire()
    { return Bytes(Golden1); }
    static byte[] With(byte[] b,int at,long val,int n)
    { byte[] copy=(byte[])b.Clone(); LE(copy,at,val,n); return copy; }
    static void RejectWrite(byte[] data,string label)
    { Reject(delegate { CatalogSegmentManifest.Deserialize(data); },label); }

    static void Golden()
    {
        var a=Genesis();
        var b=Second(a);
        Check(a.ManifestSha256 == Expected0 && Hash(GenesisWire())==Expected0,"independent genesis SHA");
        Check(b.ManifestSha256 == Expected1 && Hash(SecondWire())==Expected1,"independent chained SHA");
        Check(a.Serialize().SequenceEqual(GenesisWire()),"genesis canonical bytes");
        Check(b.Serialize().SequenceEqual(SecondWire()),"second canonical bytes");
        var expected=CatalogSegmentManifest.Deserialize(SecondWire());
        Check(expected.Sequence==1 && expected.FirstOrdinal==2 && expected.Count==3,"ordinal/count");
        Check(expected.FirstStart==325 && expected.LastEnd==889,"raw byte interval");
        Check(expected.PayloadBytes==1243 && expected.SegmentFileBytes==1547,"segment sizes");
        Check(expected.CumulativeRows==5 && expected.CumulativePayloadBytes==2014 &&
            expected.CumulativeSegmentFileBytes==2574,"complete cumulative totals");
        Check(expected.GenerationSha256==G && expected.SegmentFileSha256==F &&
            expected.RawSpanSha256==R && expected.TypedRowsSha256==T && expected.PreviousManifestSha256==Expected0,"all five digest offsets");
        Verify(null,a,889);
        Verify(a,b,889); ++checks;
        Verify(a,expected,889); ++checks;
        Check(expected.Serialize().SequenceEqual(SecondWire()),"round trip independently authored record");
        var uc=CatalogSegmentManifest.Create(G.ToUpperInvariant(),0,0,2,43,317,771,1027,
            F.ToUpperInvariant(),R.ToUpperInvariant(),T.ToUpperInvariant(),null);
        CatalogSegmentManifest.ValidateNext(G.ToUpperInvariant(),889,null,uc);
        Check(uc.ManifestSha256==Expected0,"uppercase text normalization");
        var external=expected.Serialize(); external[0]=0;
        var source=SecondWire(); var detached=CatalogSegmentManifest.Deserialize(source); source[100]^=0x40;
        Check(detached.Serialize().SequenceEqual(SecondWire()) && expected.Serialize().SequenceEqual(SecondWire()),
            "input and output arrays cannot mutate immutable manifest");
    }

    static void InvalidShapes()
    {
        RejectWrite(null,"null record");
        byte[] a=GenesisWire(), b=SecondWire();
        for (int i=0;i<RecordBytes;++i)
            RejectWrite(a.Take(i).ToArray(),"truncated length "+i);
        RejectWrite(a.Concat(new byte[]{0}).ToArray(),"trailing bytes");
        RejectWrite(a.Concat(b).ToArray(),"concatenated records");
        RejectWrite(With(a,8,0,4),"version zero");
        RejectWrite(With(a,8,2,4),"unknown version");
        RejectWrite(With(a,8,Int32.MinValue,4),"negative version");
        for (int i=0;i<8;i++) RejectWrite(With(a,i,0,1),"corrupt magic "+i);
        RejectWrite(With(a,12,-1,4),"negative sequence");
        RejectWrite(With(a,12,8192,4),"sequence upper limit");
        RejectWrite(With(a,16,1,4),"nonzero genesis ordinal");
        RejectWrite(With(b,16,0,4),"non-genesis first ordinal zero");
        RejectWrite(With(a,16,-1,4),"negative ordinal");
        RejectWrite(With(a,20,0,4),"zero count");
        RejectWrite(With(a,20,-1,4),"negative count");
        RejectWrite(With(a,20,257,4),"more than 256 rows in segment");
        RejectWrite(With(a,24,-1,8),"negative first start");
        RejectWrite(With(a,32,43,8),"empty span");
        RejectWrite(With(a,32,42,8),"reversed span");
        RejectWrite(With(a,32,44,8),"span smaller than row count");
        RejectWrite(With(a,32,47,8),"span smaller than two braces and separator");
        RejectWrite(With(a,32,InputMax+1,8),"source cap");
        RejectWrite(With(a,32,Int64.MaxValue,8),"absurd source end");
        RejectWrite(With(a,40,1,8),"payload smaller than row count");
        RejectWrite(With(a,40,-1,8),"negative payload");
        RejectWrite(With(a,40,PayloadMax+1,8),"payload segment cap");
        RejectWrite(With(a,40,Int64.MaxValue,8),"payload overflow");
        RejectWrite(With(a,48,1026,8),"file size short");
        RejectWrite(With(a,48,1028,8),"file size long");
        RejectWrite(With(a,56,3,4),"cumulative rows wrong");
        RejectWrite(With(b,60,1242,8),"cumulative payload smaller than local");
        RejectWrite(With(b,60,Int64.MaxValue,8),"cumulative payload overflow");
        RejectWrite(With(b,68,2573,8),"cumulative file bytes wrong");
        RejectWrite(With(a,204,1,1),"non-null genesis predecessor");
        Array.Clear(b,204,32);
        RejectWrite(b,"zero previous hash for sequence 1");
        // Correctly recompute all self-consistency fields so limits cannot be
        // accidentally satisfied by unrelated checksum/total rejections.
        long p=1024L*1024+1;
        RejectWrite(MakeBytes(0,0,1,1,9,p,Size(1,p),1,p,Size(1,p),G,F,R,T,Zero),"one-row payload bound");
        RejectWrite(MakeBytes(0,0,1,1,1024L*1024+2,1,Size(1,1),1,1,Size(1,1),G,F,R,T,Zero),"one-row raw bound");
        RejectWrite(MakeBytes(0,0,257,1,1000,257,Size(257,257),257,257,Size(257,257),G,F,R,T,Zero),"actual self-consistent oversized segment");
        RejectWrite(MakeBytes(1,257,1,771,773,1,Size(1,1),258,258,Size(258,258)+160,G,F,R,T,Expected0),"prefix cannot contain 257 rows in one segment");
        RejectWrite(MakeBytes(1,2,1,5,7,1,Size(1,1),3,3,Size(3,3)+160,G,F,R,T,Expected0),"raw start before minimum prior rows and separators");
    }

    static void ChainTampering()
    {
        var g=Genesis(); var s=Second(g);
        var a=GenesisWire(); var b=SecondWire();
        // One-bit mutation of every predecessor byte. Its known successor
        // must not validate against a different predecessor even if encoding
        // remains structurally valid. SHA alone does not authenticate a head.
        for(int i=0;i<a.Length;i++)
        {
            byte[] copy=(byte[])a.Clone(); copy[i]^=1;
            int k=i;
            Reject(delegate {
                var predecessor=CatalogSegmentManifest.Deserialize(copy);
                Verify(null,predecessor,889);
                Verify(predecessor,s,889);
            },"old predecessor byte "+k);
        }
        Reject(delegate { Verify(null,s,889); },"skip genesis");
        Reject(delegate { Verify(g,g,889); },"duplicate sequence");
        Reject(delegate { Verify(s,g,889); },"reorder");
        Reject(delegate { Verify(g,s,888); },"actual JSON bounds");
        Reject(delegate { Verify(g,s,0); },"empty JSON");
        Reject(delegate { Verify(g,s,InputMax+1); },"JSON limit");
        Reject(delegate { Verify(g,s,-1); },"negative JSON length");
        Reject(delegate { CatalogSegmentManifest.ValidateNext(F,889,g,s); },"expected external generation mismatch");
        Reject(delegate { CatalogSegmentManifest.ValidateNext(G,889,g,null); },"null next");
        // Fields of following records can be internally coherent but wrong
        // relative to the trusted predecessor.
        byte[] skipped=MakeBytes(2,2,3,325,889,1243,1547,5,2014,2734,G,F,R,T,Expected0);
        Reject(delegate { Verify(g,CatalogSegmentManifest.Deserialize(skipped),889); },"skipped sequence");
        byte[] gap=MakeBytes(1,3,3,325,889,1243,1547,6,2014,2622,G,F,R,T,Expected0);
        Reject(delegate { Verify(g,CatalogSegmentManifest.Deserialize(gap),889); },"ordinal gap");
        byte[] repeat=MakeBytes(1,1,3,325,889,1243,1547,4,2014,2526,G,F,R,T,Expected0);
        Reject(delegate { Verify(g,CatalogSegmentManifest.Deserialize(repeat),889); },"ordinal repeat");
        byte[] overlap=With(b,24,316,8);
        Reject(delegate { Verify(g,CatalogSegmentManifest.Deserialize(overlap),889); },"overlapping raw byte intervals");
        byte[] lie=With(With(b,60,2015,8),68,2575,8);
        Reject(delegate { Verify(g,CatalogSegmentManifest.Deserialize(lie),889); },"coherent but false cumulative payload");
        byte[] wrong=With(b,204,0,1);
        Reject(delegate { Verify(g,CatalogSegmentManifest.Deserialize(wrong),889); },"wrong predecessor digest");
        byte[] wrongGeneration=With(b,76,37,1);
        Reject(delegate { Verify(g,CatalogSegmentManifest.Deserialize(wrongGeneration),889); },"new generation inserted into chain");
        // The complete raw intervals exclude the required JSON comma. A gap
        // is necessary but does not prove a separator or valid cursor.
        var adjacent=CatalogSegmentManifest.Deserialize(With(b,24,317,8));
        Reject(delegate { Verify(g,adjacent,889); },"adjacent spans leave no byte for comma");
        var gapWithin=CatalogSegmentManifest.Deserialize(With(b,24,499,8));
        Verify(g,gapWithin,889); ++checks;
        // A changed final digest is not a validated payload or authenticated
        // head. Structural acceptance is expected; caller must compare the
        // expected head SHA and independently reverify all payload bytes.
        foreach (int i in new[]{108,140,172})
        {
            byte[] alt=(byte[])b.Clone(); alt[i]^=1;
            var changed=CatalogSegmentManifest.Deserialize(alt);
            Verify(g,changed,889);
            Check(changed.ManifestSha256!=Expected1,"untrusted altered tail changes digest at "+i);
        }
    }

    static void BadCreateInputs()
    {
        foreach(string value in new[]{null,"","..\\catalog-rows.v1","https://example.invalid/",new String('x',64),new String('0',63),new String('0',65),new String('0',63)+"\uFF21"})
        {
            Reject(delegate { CatalogSegmentManifest.Create(value,0,0,2,43,317,771,1027,F,R,T,null); },"invalid generation text");
            Reject(delegate { CatalogSegmentManifest.Create(G,0,0,2,43,317,771,1027,value,R,T,null); },"invalid file digest, not a path");
            Reject(delegate { CatalogSegmentManifest.Create(G,0,0,2,43,317,771,1027,F,value,T,null); },"invalid raw digest");
            Reject(delegate { CatalogSegmentManifest.Create(G,0,0,2,43,317,771,1027,F,R,value,null); },"invalid typed digest");
            Reject(delegate { CatalogSegmentManifest.ValidateNext(value,889,null,Genesis()); },"invalid expected generation");
        }
        var a=Genesis();
        Reject(delegate { Create(1,2,3,316,889,1243,a); },"overlap rejected during creation");
        Reject(delegate { Create(1,3,3,325,889,1243,a); },"ordinal gap rejected during creation");
        Reject(delegate { Create(2,2,3,325,889,1243,a); },"sequence gap rejected during creation");
        Reject(delegate { Create(0,0,2,43,317,771,a); },"genesis with previous");
        Reject(delegate { Create(1,2,3,325,889,1243,null); },"missing predecessor");
        Reject(delegate { CatalogSegmentManifest.Create(F,1,2,3,325,889,1243,1547,F,R,T,a); },"generation mismatch during creation");
        Reject(delegate { CatalogSegmentManifest.Create(G,0,0,2,43,317,771,1028,F,R,T,null); },"file size during creation");
    }

    static void Limits()
    {
        // Exactly 8192 consecutive segments, not a fabricated last record.
        CatalogSegmentManifest chain=null;
        for(int i=0;i<8192;i++)
        {
            var n=Create(i,i,1,3L*i+1,3L*i+3,1,chain);
            Verify(chain,n,InputMax);
            chain=n;
            ++checks;
        }
        var capped=chain;
        Check(capped.CumulativeRows==8192 && capped.CumulativeSegmentFileBytes==8192L*209,"full sequence budget");
        Reject(delegate { Create(8192,8192,1,24577,24579,1,capped); },"sequence exhausted");
        // Full ordinal cap on a chain built with varying final chunk sizes.
        chain=null; int first=0, seq=0;
        while(first<Rows)
        {
            int c=Math.Min(SegmentRows,Rows-first);
            var n=Create(seq,first,c,4L*first+1,4L*(first+c),c,chain);
            Verify(chain,n,InputMax); ++checks;
            first+=c; ++seq; chain=n;
        }
        Check(chain.CumulativeRows==Rows && chain.CumulativePayloadBytes==Rows,"exact row/cumulative bound");
        var full=chain;
        Reject(delegate { Create(seq,first,1,4L*first+1,4L*first+3,1,full); },"row limit exhausted");
        // Compact bytes, not sum of multiple segment headers, is the store
        // bound. Exactly 512 MiB is admitted; one extra byte is refused.
        chain=null;
        for(int i=0;i<127;i++)
        {
            var n=Create(i,4*i,4,100L*i+1,100L*i+99,PayloadMax,chain);
            Verify(chain,n,InputMax); ++checks; chain=n;
        }
        long lastPayload=StoreMax - 160 - 48L*512 - 127L*PayloadMax;
        var before=chain;
        var exact=Create(127,508,4,12701,12799,lastPayload,before);
        Verify(before,exact,InputMax);
        Check(exact.CumulativePayloadBytes+48L*exact.CumulativeRows+160==StoreMax,"512 MiB exact compact accounting");
        Check(exact.CumulativeSegmentFileBytes==StoreMax+127*160,"segment headers accounted separately");
        Reject(delegate { Create(127,508,4,12701,12799,lastPayload+1,before); },"512 MiB plus one compact payload byte");
        var exactSingle=Create(0,0,1,1,1024L*1024+1,1024L*1024,null);
        Verify(null,exactSingle,InputMax);
        Check(exactSingle.PayloadBytes==1024L*1024 && exactSingle.LastEnd-exactSingle.FirstStart==1024L*1024,
            "exact 1 MiB raw and typed single row, metadata only");
        var atEnd=Create(0,0,1,InputMax-2,InputMax,1,null);
        Verify(null,atEnd,InputMax); ++checks;
        Reject(delegate { Verify(null,atEnd,InputMax-1); },"last byte beyond actual source");
    }

    public static int Main()
    {
        Golden(); InvalidShapes(); ChainTampering(); BadCreateInputs(); Limits();
        Console.WriteLine("Manifest holdout: {0} checks, {1} refusals; independent SHA/byte vectors; no payload IO or resume assertion.",checks,rejects);
        return 0;
    }
}
