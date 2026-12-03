using DocumentVault.Caching;
using DocumentVault.Context;
using DocumentVault.Infrastructure;
using DocumentVault.Services;
using Microsoft.Extensions.DependencyInjection;

namespace DocumentVault;

public static class DocumentVaultRegistration
{
    public static IServiceCollection AddDocumentVaultServices(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<IVaultCallerContext, AmbientVaultCallerContext>();
        services.AddSingleton<VaultTreeRepository>();
        services.AddSingleton<IRoleDirectory, RoleDirectoryService>();
        services.AddSingleton<IEffectivePermissionCache, EffectivePermissionCache>();
        services.AddSingleton<PermissionEvaluator>();
        services.AddSingleton<DocumentVaultService>();
        return services;
    }
}
