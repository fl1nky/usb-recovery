using System;

namespace UsbRecovery
{
    public sealed class RecoveryStageProgress
    {
        public string Key,Title,State;
        public long Completed,Total,Candidates=-1;
        // Optional read-only samples from a durably accepted stage, never a partial file.
        public EarlyPreviewSample[] EarlySamples;
        public string EarlyPreviewDirectory;
        // Published only after the session has durably accepted the checkpoint.
        public long CheckpointSequence;
        public bool ResumingCheckpoint;
    }
}
