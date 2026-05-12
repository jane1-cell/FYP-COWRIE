IF OBJECT_ID('dbo.ThreatIntelCache', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ThreatIntelCache (
        CacheID INT IDENTITY(1,1) PRIMARY KEY,
        SHA256Hash NVARCHAR(128) NOT NULL UNIQUE,
        VTDetectionCount INT NOT NULL DEFAULT 0,
        VTMalicious BIT NOT NULL DEFAULT 0,
        VTReputation INT NOT NULL DEFAULT 0,
        LastChecked DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        Source NVARCHAR(64) NOT NULL DEFAULT 'VirusTotal',
        Verdict NVARCHAR(64) NOT NULL DEFAULT 'UNKNOWN',
        EngineSummary NVARCHAR(MAX) NULL,
        Notes NVARCHAR(MAX) NULL
    );
END;

IF OBJECT_ID('dbo.FileAnalysisResults', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.FileAnalysisResults (
        AnalysisID INT IDENTITY(1,1) PRIMARY KEY,
        SourceType NVARCHAR(32) NOT NULL,
        RelatedTable NVARCHAR(64) NULL,
        RelatedLogID INT NULL,
        RelatedSessionID NVARCHAR(128) NULL,
        RelatedSrcIP NVARCHAR(64) NULL,
        FileName NVARCHAR(255) NOT NULL,
        FilePath NVARCHAR(1024) NOT NULL,
        FileSHA256 NVARCHAR(128) NOT NULL,
        ExtensionSuspicious BIT NOT NULL DEFAULT 0,
        FilenameSuspicious BIT NOT NULL DEFAULT 0,
        MimeType NVARCHAR(255) NULL,
        ExpectedMimeTypes NVARCHAR(512) NULL,
        MimeMismatch BIT NOT NULL DEFAULT 0,
        VTStatus NVARCHAR(64) NULL,
        VTMalicious BIT NOT NULL DEFAULT 0,
        VTDetectionCount INT NOT NULL DEFAULT 0,
        VTReputation INT NOT NULL DEFAULT 0,
        VTLastChecked DATETIME2 NULL,
        VTEngineSummary NVARCHAR(MAX) NULL,
        VTVerdict NVARCHAR(64) NULL,
        YaraMatched BIT NOT NULL DEFAULT 0,
        YaraRuleName NVARCHAR(512) NULL,
        YaraSeverity NVARCHAR(32) NULL,
        YaraDescription NVARCHAR(MAX) NULL,
        RiskScore INT NOT NULL DEFAULT 0,
        RiskLevel NVARCHAR(32) NOT NULL DEFAULT 'LOW',
        AnalysisStatus NVARCHAR(64) NOT NULL DEFAULT 'COMPLETE',
        AnalysisTime DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
    );
END;

IF NOT EXISTS (
    SELECT 1 FROM sys.indexes
    WHERE name = 'IX_FileAnalysisResults_RelatedLog'
      AND object_id = OBJECT_ID('dbo.FileAnalysisResults')
)
BEGIN
    CREATE INDEX IX_FileAnalysisResults_RelatedLog
        ON dbo.FileAnalysisResults (RelatedTable, RelatedLogID, AnalysisTime DESC);
END;

IF NOT EXISTS (
    SELECT 1 FROM sys.indexes
    WHERE name = 'IX_FileAnalysisResults_SHA256'
      AND object_id = OBJECT_ID('dbo.FileAnalysisResults')
)
BEGIN
    CREATE INDEX IX_FileAnalysisResults_SHA256
        ON dbo.FileAnalysisResults (FileSHA256, SourceType, AnalysisTime DESC);
END;

IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'FileSHA256') IS NULL
    ALTER TABLE dbo.WebHoneypotLogs ADD FileSHA256 NVARCHAR(128) NULL;
IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'MimeType') IS NULL
    ALTER TABLE dbo.WebHoneypotLogs ADD MimeType NVARCHAR(255) NULL;
IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'MimeMismatch') IS NULL
    ALTER TABLE dbo.WebHoneypotLogs ADD MimeMismatch BIT NOT NULL DEFAULT 0;
IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'VTMalicious') IS NULL
    ALTER TABLE dbo.WebHoneypotLogs ADD VTMalicious BIT NOT NULL DEFAULT 0;
IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'VTDetectionCount') IS NULL
    ALTER TABLE dbo.WebHoneypotLogs ADD VTDetectionCount INT NOT NULL DEFAULT 0;
IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'VTLastChecked') IS NULL
    ALTER TABLE dbo.WebHoneypotLogs ADD VTLastChecked DATETIME2 NULL;
IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'YaraMatched') IS NULL
    ALTER TABLE dbo.WebHoneypotLogs ADD YaraMatched BIT NOT NULL DEFAULT 0;
IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'YaraRuleName') IS NULL
    ALTER TABLE dbo.WebHoneypotLogs ADD YaraRuleName NVARCHAR(512) NULL;
IF OBJECT_ID('dbo.WebHoneypotLogs', 'U') IS NOT NULL AND COL_LENGTH('dbo.WebHoneypotLogs', 'YaraSeverity') IS NULL
    ALTER TABLE dbo.WebHoneypotLogs ADD YaraSeverity NVARCHAR(32) NULL;
