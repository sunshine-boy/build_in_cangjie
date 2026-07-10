// OpenPGPDetachedSignatureGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPDetachedSignatureGenerator
// 模块: bouncycastle::openpgp::api

use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureGenerator
use std::collection
use std::io

class OpenPGPDetachedSignatureGenerator {

    public func sign(inputStream: InputStream): OpenPGPSignature.OpenPGPDocumentSignature {
    addSignToGenerator()
    let buf: Array<Int8> = Array<Int8>(2048)
    var r: Int64
    while ((r = inputStream.read(buf)) != -1)        {
            for (Iterator it = signatureGenerators.iterator(); it.hasNext();)
            {
                ((PGPSignatureGenerator) it.next()).update(buf, 0, r) {
        }
    }
    let documentSignatures: OpenPGPSignature.OpenPGPDocumentSignature = ArrayList()
    for (i in 0..signatureGenerators.size) {
        let sigGen: PGPSignatureGenerator = signatureGenerators[i]
        let signature: PGPSignature = sigGen.generate()
        OpenPGPSignature.OpenPGPDocumentSignature docSig = new OpenPGPSignature.OpenPGPDocumentSignature(                    signature, signingKeys[i])
        documentSignatures.append(docSig)
    }
    return documentSignatures
    }

}