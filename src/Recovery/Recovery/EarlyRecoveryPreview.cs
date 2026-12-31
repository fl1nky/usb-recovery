using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace UsbRecovery
{
    // Bounded metadata snapshot from a durably completed, hashed stage. No
    // directory walk, extra file reads, catalog mutation, or content decoding.
    public sealed class EarlyPreviewSample
    {
        public string RelativePath { get; private set; }
        public string Sha256 { get; private set; }
        public long Bytes { get; private set; }
        public string Stage { get; private set; }

        EarlyPreviewSample(string stage, SessionArtifact artifact)
        {
            Stage = stage; RelativePath = artifact.Path; Sha256 = artifact.Sha256; Bytes = artifact.Bytes;
        }

        internal const int MaximumPerStage = 4;
        internal const int MaximumInspected = 2048;
        internal static readonly EarlyPreviewSample[] Empty = new EarlyPreviewSample[0];
        static readonly char[] Invalid = Path.GetInvalidFileNameChars();

        static bool AllowedRoot(string key, string[] parts)
        {
            if (parts.Length < 2) return false;
            switch (key)
            {
                case "text": return parts[0] == "text-fragments";
                case "photos": return parts[0] == "extra-photos";
                case "fragmented-photos": return parts[0] == "fragmented-photos";
                case "fat": return parts.Length >= 3 && parts[0] == "filesystem" && parts[1] == "files";
                case "ext4": case "refs": case "apfs": return parts.Length >= 3 && parts[0] == key && parts[1] == "files";
                case "ntfs-records": return parts.Length >= 3 && parts[0] == "metadata-rescue" && parts[1] == "files";
                case "ntfs": return parts.Length >= 4 && parts[0] == "ntfs" && parts[1].StartsWith("partition-", StringComparison.Ordinal) && parts[2] == "data";
                case "photorec": return parts[0].StartsWith("files.", StringComparison.Ordinal) && parts[0].Length > 6 && parts[0].Substring(6).All(c => c >= '0' && c <= '9');
                default: return false;
            }
        }

        static bool ValidPart(string part)
        {
            if (part.Length == 0 || part.Length > 255 || part.EndsWith(".", StringComparison.Ordinal) ||
                part.EndsWith(" ", StringComparison.Ordinal) || part.IndexOfAny(Invalid) >= 0) return false;
            // Do not hand DOS devices (including extensions and superscript
            // aliases) to Win32 even if an imported inventory mentions them.
            string stem = part.Split('.')[0].TrimEnd().ToUpperInvariant();
            return stem != "NUL" && stem != "CON" && stem != "PRN" && stem != "AUX" && stem != "CONIN$" && stem != "CONOUT$" &&
                !(stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal))
                  && "0123456789¹²³".IndexOf(stem[3]) >= 0);
        }

        static bool Available(string key, SessionArtifact artifact)
        {
            if (artifact == null || artifact.Bytes <= 0 || artifact.Bytes > 8 * 1024 * 1024 ||
                String.IsNullOrEmpty(artifact.Path) || artifact.Path.Length > 1024 || artifact.Path.IndexOf('\\') >= 0 ||
                artifact.Sha256 == null || artifact.Sha256.Length != 64 || !artifact.Sha256.All(Uri.IsHexDigit)) return false;
            var parts = artifact.Path.Split('/');
            if (!AllowedRoot(key, parts) || !parts.All(ValidPart)) return false;
            string ext = Path.GetExtension(parts[parts.Length - 1]).ToLowerInvariant();
            switch (ext)
            {
                case ".jpg": case ".jpeg": case ".png": case ".gif": case ".bmp": return true;
                case ".txt": case ".csv": case ".md": return artifact.Bytes <= 128 * 1024;
                default: return false;
            }
        }

        internal static EarlyPreviewSample[] Select(SessionStage stage)
        {
            if (stage == null || stage.Status != "complete" || stage.Candidates < 1 || stage.Artifacts == null) return Empty;
            var result = new List<EarlyPreviewSample>(MaximumPerStage);
            for (int i = 0; i < stage.Artifacts.Count && i < MaximumInspected && result.Count < MaximumPerStage; i++)
            {
                var artifact = stage.Artifacts[i];
                if (Available(stage.Key, artifact)) result.Add(new EarlyPreviewSample(stage.Key, artifact));
            }
            return result.Count == 0 ? Empty : result.ToArray();
        }

        public override string ToString() { return RelativePath; }
    }
}
