using System.Collections.ObjectModel;
using System.Windows.Media;
using LockSuite.Core;

namespace LockSuite.UI.ViewModels;

public sealed class PackViewModel : ViewModelBase
{
    private string _name = "";
    private bool _enabled;
    private bool _builtIn;
    private bool _blocks;
    private string? _id;
    private bool _isExpanded;
    private bool _isOpenUrlBlocked;

    /// <summary>Id del preset de fabrica (null en paquetes creados por el tutor).</summary>
    public string? Id
    {
        get => _id;
        set
        {
            if (SetProperty(ref _id, value))
            {
                OnPropertyChanged(nameof(Preset));
                OnPropertyChanged(nameof(IsService));
                OnPropertyChanged(nameof(Title));
                OnPropertyChanged(nameof(Icon));
                OnPropertyChanged(nameof(Description));
                OnPropertyChanged(nameof(Notice));
                OnPropertyChanged(nameof(HasNotice));
                OnPropertyChanged(nameof(OpenUrl));
                OnPropertyChanged(nameof(CanOpen));
                OnPropertyChanged(nameof(ToggleText));
                OnPropertyChanged(nameof(VisualBackground));
                OnPropertyChanged(nameof(VisualForeground));
                OnPropertyChanged(nameof(VisualGeometry));
            }
        }
    }

    public string Name
    {
        get => _name;
        set
        {
            if (SetProperty(ref _name, value))
            {
                OnPropertyChanged(nameof(Title));
                OnPropertyChanged(nameof(ToggleText));
            }
        }
    }

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (SetProperty(ref _enabled, value))
            {
                OnPropertyChanged(nameof(StateText));
                OnPropertyChanged(nameof(ToggleText));
                OnPropertyChanged(nameof(CanOpen));
            }
        }
    }

    public bool BuiltIn
    {
        get => _builtIn;
        set => SetProperty(ref _builtIn, value);
    }

    /// <summary>True: paquete de bloqueo (sus dominios se bloquean aunque otro paquete los permita).</summary>
    public bool Blocks
    {
        get => _blocks;
        set
        {
            if (SetProperty(ref _blocks, value))
            {
                OnPropertyChanged(nameof(StateText));
                OnPropertyChanged(nameof(DomainSummary));
                OnPropertyChanged(nameof(EnabledLabel));
                OnPropertyChanged(nameof(Icon));
                OnPropertyChanged(nameof(VisualBackground));
                OnPropertyChanged(nameof(VisualForeground));
                OnPropertyChanged(nameof(VisualGeometry));
            }
        }
    }

    public bool IsExpanded
    {
        get => _isExpanded;
        set => SetProperty(ref _isExpanded, value);
    }

    public bool IsOpenUrlBlocked
    {
        get => _isOpenUrlBlocked;
        set
        {
            if (SetProperty(ref _isOpenUrlBlocked, value))
            {
                OnPropertyChanged(nameof(CanOpen));
            }
        }
    }

    public ObservableCollection<string> Domains { get; } = new();

    /// <summary>Dominios del preset que el tutor quito a mano (solo paquetes de fabrica).</summary>
    public ObservableCollection<string> Excluded { get; } = new();

    // ----- Datos de la tarjeta (vienen del catalogo de presets) -----

    public PresetDefinition? Preset => Presets.Find(Id);

    /// <summary>True si se muestra como tarjeta "Permitir X" (Gmail, Drive, ...).</summary>
    public bool IsService => Preset?.IsService == true;

    public string Title => string.IsNullOrEmpty(Preset?.Title) ? Name : Preset!.Title;

    public string Icon => string.IsNullOrEmpty(Preset?.Icon) ? (Blocks ? "🚫" : "📦") : Preset!.Icon;

    public ServiceVisual Visual => ServiceVisualRegistry.GetForId(Id, Blocks);
    public string VisualBackground => Visual.BackgroundHex;
    public string VisualForeground => Visual.ForegroundHex;
    public Geometry VisualGeometry => Visual.IconGeometry;

    public string Description => Preset?.Description ?? "";

    public string Notice => Preset?.Notice ?? "";

    public bool HasNotice => !string.IsNullOrEmpty(Notice);

    public string OpenUrl => Preset?.OpenUrl ?? "";

    /// <summary>El boton "Abrir" solo tiene sentido si el servicio esta permitido y su URL no esta bloqueada.</summary>
    public bool CanOpen => Enabled && !string.IsNullOrEmpty(OpenUrl) && !IsOpenUrlBlocked;

    public string StateText => Blocks
        ? (Enabled ? "Bloqueo activo" : "Bloqueo desactivado")
        : (Enabled ? "✓ Permitido" : "Bloqueado");

    /// <summary>Texto del boton de la tarjeta: "Permitir Gmail" / "Bloquear Gmail".</summary>
    public string ToggleText => Enabled ? $"Bloquear {Title}" : $"Permitir {Title}";

    public string EnabledLabel => Blocks ? "Activo" : "Habilitado";

    public string DomainSummary => Blocks
        ? $"{Domains.Count} {(Domains.Count == 1 ? "dominio siempre bloqueado" : "dominios siempre bloqueados")}"
        : $"{Domains.Count} {(Domains.Count == 1 ? "dominio" : "dominios")}";

    public DomainPack ToModel()
    {
        var pack = new DomainPack
        {
            Id = Id,
            Name = Name,
            Enabled = Enabled,
            BuiltIn = BuiltIn,
            Blocks = Blocks
        };
        pack.Domains.AddRange(Domains);
        pack.Excluded.AddRange(Excluded);
        return pack;
    }

    public void SyncFrom(DomainPack pack)
    {
        Id = pack.Id;
        Name = pack.Name;
        Enabled = pack.Enabled;
        BuiltIn = pack.BuiltIn;
        Blocks = pack.Blocks;

        SyncStringCollection(Domains, pack.Domains);
        SyncStringCollection(Excluded, pack.Excluded);
        OnPropertyChanged(nameof(DomainSummary));
    }

    private static void SyncStringCollection(ObservableCollection<string> target, System.Collections.Generic.List<string>? source)
    {
        var items = source ?? new System.Collections.Generic.List<string>();
        if (target.Count == items.Count)
        {
            bool identical = true;
            for (int i = 0; i < items.Count; i++)
            {
                if (!string.Equals(target[i], items[i], System.StringComparison.Ordinal))
                {
                    identical = false;
                    break;
                }
            }
            if (identical) return;
        }

        target.Clear();
        foreach (var item in items)
        {
            target.Add(item);
        }
    }

    public static PackViewModel FromModel(DomainPack pack)
    {
        var vm = new PackViewModel();
        vm.SyncFrom(pack);
        return vm;
    }
}
