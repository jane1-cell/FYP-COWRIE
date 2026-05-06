IF OBJECT_ID('dbo.ReportEvents', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ReportEvents (
        ReportEventID INT IDENTITY(1,1) PRIMARY KEY,
        ReportID INT NOT NULL,
        CowrieLogID INT NULL,
        AttackType NVARCHAR(128) NULL,
        AttackPhase NVARCHAR(128) NULL,
        Severity NVARCHAR(32) NULL,
        RiskScore INT NULL,
        Explanation NVARCHAR(MAX) NULL
    );
END;

IF OBJECT_ID('dbo.Reports', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.Reports (
        ReportID INT IDENTITY(1,1) PRIMARY KEY,
        ReportName NVARCHAR(255) NOT NULL,
        ReportType NVARCHAR(128) NOT NULL,
        Format NVARCHAR(16) NOT NULL,
        FilePath NVARCHAR(1024) NOT NULL,
        GeneratedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        GeneratedBy NVARCHAR(128) NULL,
        DateRangeStart DATETIME2 NULL,
        DateRangeEnd DATETIME2 NULL,
        Status NVARCHAR(32) NOT NULL DEFAULT 'Generated',
        Summary NVARCHAR(MAX) NULL
    );
END;

IF OBJECT_ID('dbo.ScheduledReports', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ScheduledReports (
        ScheduleID INT IDENTITY(1,1) PRIMARY KEY,
        ReportType NVARCHAR(128) NOT NULL,
        Format NVARCHAR(16) NOT NULL,
        Frequency NVARCHAR(32) NOT NULL,
        GenerationTime TIME NOT NULL,
        RecipientEmail NVARCHAR(255) NULL,
        SeverityFilter NVARCHAR(32) NULL,
        AttackPhaseFilter NVARCHAR(128) NULL,
        IncludeRawLogs BIT NOT NULL DEFAULT 1,
        IsActive BIT NOT NULL DEFAULT 1,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        LastGeneratedAt DATETIME2 NULL,
        NextRunTime DATETIME2 NULL
    );
END;

IF NOT EXISTS (
    SELECT 1 FROM sys.foreign_keys WHERE name = 'FK_ReportEvents_Reports'
)
BEGIN
    ALTER TABLE dbo.ReportEvents
    ADD CONSTRAINT FK_ReportEvents_Reports
    FOREIGN KEY (ReportID) REFERENCES dbo.Reports(ReportID);
END;
