// DeferredElementSupplier.cj — 自动翻译
// 源: org.bouncycastle.oer.DeferredElementSupplier
// 模块: bouncycastle::oer

class DeferredElementSupplier {

    public func build(): Element {
    synchronized (this)        {
            if (buildProduct == null)
            {
                buildProduct = src.build();
            }
            return buildProduct;
        }
    }

}