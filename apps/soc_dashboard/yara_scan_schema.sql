IF OBJECT_ID('dbo.YaraScanResults', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.YaraScanResults (
        ScanID INT IDENTITY(1,1) PRIMARY KEY,
        SourceType NVARCHAR(32) NOT NULL,
        RelatedTable NVARCHAR(64) NULL,
        RelatedLogID INT NULL,
        RelatedSessionID NVARCHAR(128) NULL,
        RelatedSrcIP NVARCHAR(64) NULL,
        FileName NVARCHAR(255) NOT NULL,
        FilePath NVARCHAR(1024) NOT NULL,
        FileHash NVARCHAR(128) NULL,
        MatchedRule NVARCHAR(255) NULL,
        RuleSeverity NVARCHAR(32) NULL,
        RuleDescription NVARCHAR(MAX) NULL,
        RuleTags NVARCHAR(255) NULL,
        ScanStatus NVARCHAR(32) NOT NULL,
        ScanTime DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
    );
END;

IF NOT EXISTS (
    SELECT 1
    FROM sys.indexes
    WHERE name = 'IX_YaraScanResults_RelatedLogID'
      AND object_id = OBJECT_ID('dbo.YaraScanResults')
)
BEGIN
    CREATE INDEX IX_YaraScanResults_RelatedLogID
        ON dbo.YaraScanResults (RelatedTable, RelatedLogID, ScanTime DESC);
END;

IF NOT EXISTS (
    SELECT 1
    FROM sys.indexes
    WHERE name = 'IX_YaraScanResults_FileHash'
      AND object_id = OBJECT_ID('dbo.YaraScanResults')
)
BEGIN
    CREATE INDEX IX_YaraScanResults_FileHash
        ON dbo.YaraScanResults (FileHash, SourceType, ScanTime DESC);
END;
