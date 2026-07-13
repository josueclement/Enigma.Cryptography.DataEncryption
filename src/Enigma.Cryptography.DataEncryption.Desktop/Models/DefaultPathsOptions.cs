namespace Enigma.Cryptography.DataEncryption.Desktop.Models;

public class DefaultPathsOptions
{
    public const string SectionName = "DefaultPaths";

    /// <summary>Default directory for key-pair (.pem) browse dialogs.</summary>
    public string Keys { get; set; } = "";

    /// <summary>Default directory for encrypt / decrypt file browse dialogs.</summary>
    public string Files { get; set; } = "";

    /// <summary>The persisted UI theme ("Dark" or "Light"). Defaults to Dark.</summary>
    public string Theme { get; set; } = "Dark";
}
