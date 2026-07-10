// ESTServiceBuilder.cj — 自动翻译
// 源: org.bouncycastle.est.ESTServiceBuilder
// 模块: bouncycastle::est

class ESTServiceBuilder {

    public func withLabel(label: String): ESTServiceBuilder {
    this.label = label
    return this
    }

    public func withClientProvider(clientProvider: ESTClientProvider): ESTServiceBuilder {
    this.clientProvider = clientProvider
    return this
    }

    public func build(): ESTService {
    return ESTService(server,            label,            clientProvider)
    }

}