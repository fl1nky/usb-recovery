using System;
using System.IO;

namespace UsbRecovery
{
    // The local Web UI's existing read-only image routing, centralized here.
    // Probe order and each reader's existing validation are part of the contract.
    internal enum ReadOnlyImageKind
    {
        Raw, E01, Vhd, Vhdx, Vmdk, Aff4, Qcow2
    }

    internal static class ReadOnlyImageFactory
    {
        internal static ReadOnlyImageKind Detect(string path)
        {
            if(E01ImageReader.IsE01File(path))return ReadOnlyImageKind.E01;
            if(VhdImageReader.IsVhdFile(path))return ReadOnlyImageKind.Vhd;
            if(VhdxImageReader.IsVhdxFile(path))return ReadOnlyImageKind.Vhdx;
            if(VmdkImageReader.IsVmdkFile(path))return ReadOnlyImageKind.Vmdk;
            if(Aff4ImageReader.IsAff4File(path))return ReadOnlyImageKind.Aff4;
            if(Qcow2ImageReader.IsQcow2File(path))return ReadOnlyImageKind.Qcow2;
            return ReadOnlyImageKind.Raw;
        }

        static Stream OpenDetected(string path,ReadOnlyImageKind kind)
        {
            switch(kind)
            {
                case ReadOnlyImageKind.E01:return E01ImageReader.Open(path);
                case ReadOnlyImageKind.Vhd:return VhdImageReader.Open(path);
                case ReadOnlyImageKind.Vhdx:return VhdxImageReader.Open(path);
                case ReadOnlyImageKind.Vmdk:return VmdkImageReader.Open(path);
                case ReadOnlyImageKind.Aff4:return Aff4ImageReader.Open(path);
                case ReadOnlyImageKind.Qcow2:return Qcow2ImageReader.Open(path);
                case ReadOnlyImageKind.Raw:return new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
                default:throw new ArgumentOutOfRangeException("kind");
            }
        }

        internal static Stream OpenRead(string path)
        {
            // If detection identifies a container, its reader must succeed.
            // Failure must not reinterpret corrupt container bytes as raw disk.
            return OpenDetected(path,Detect(path));
        }

        internal static long ProbeDisplayLength(string path)
        {
            var kind=Detect(path);
            if(kind==ReadOnlyImageKind.Raw)return new FileInfo(path).Length;
            // Keep the Web UI constructor's historical display fallback when
            // a recognized container cannot be opened. It is not a logical
            // size assertion and never changes the OpenRead routing.
            try
            {
                using(var stream=OpenDetected(path,kind))return stream.Length;
            }
            catch
            {
                return new FileInfo(path).Length;
            }
        }
    }
}
