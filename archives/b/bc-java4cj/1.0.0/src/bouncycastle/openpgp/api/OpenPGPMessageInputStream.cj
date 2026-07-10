// OpenPGPMessageInputStream.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPMessageInputStream
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::openpgp::PGPCompressedData
use bouncycastle::openpgp::PGPEncryptedDataList
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPLiteralData
use bouncycastle::openpgp::PGPMarker
use bouncycastle::openpgp::PGPObjectFactory
use bouncycastle::openpgp::PGPOnePassSignature
use bouncycastle::openpgp::PGPOnePassSignatureList
use bouncycastle::openpgp::PGPPadding
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureException
use bouncycastle::openpgp::PGPSignatureList
use std::collection
use std::io

class OpenPGPMessageInputStream {

    public func close() {
    in.close()
    var next: Any
    while ((next = objectFactory.nextObject()) != null)        {
            boolean handled = false;
            for (Iterator it = closeHandlers.iterator(); it.hasNext();)
            {
                PacketHandler handler = (PacketHandler)it.next();
                if (handler.canHandle(next))
                {
                    handler.close(next);
                    handled = true;
                    break;
                }
            }

            if (!handled)
            {
                processor.onException(new PGPException("Unexpected trailing packet encountered: " +
                    next.type.getName())) {
        }
    }
    resultBuilder.verifySignatures(processor)
    resultBuilder.closeLayer()
    }

    public func read(): Int64 {
    let i: Int64 = in.read()
    if (i >= 0)        {
            layer.onePassSignatures.update(i);
            layer.prefixedSignatures.update(i);
//            byte b = (byte)i;
//            layer.onePassVerifier.update(b);
//            layer.prefixedVerifier.update(b) {
    }
    return i
    }

    public func getResult(): Result {
    return resultBuilder.build()
    }

    public func getEncryptionMethod(): MessageEncryptionMechanism {
    return encryptionMethod
    }

    public func getDecryptionPassphrase(): Array<Rune> {
    return decryptionPassphrase
    }

    public func getSessionKey(): PGPSessionKey {
    return sessionKey
    }

    public func getCompressionAlgorithm(): Int64 {
    return compressionAlgorithm
    }

    public func getFilename(): String {
    return filename
    }

    public func getFileFormat(): Rune {
    return fileFormat
    }

    public func getFileModificationTime(): Date {
    return fileModificationTime
    }

    public func getSignatures(): OpenPGPSignature.OpenPGPDocumentSignature {
    return ArrayList(documentSignatures)
    }

    public func canHandle(packet: Any): Bool {
    return false
    }

    public func handle(packet: Any) {
    }

    public func processNestedStream(input: InputStream) {
    let decodeIn: InputStream = BCPGInputStream.wrap(input)
    let decFac: PGPObjectFactory = implementation.pgpObjectFactory(decodeIn)
    let nestedIn: OpenPGPMessageInputStream = OpenPGPMessageInputStream(decFac, processor, resultBuilder)
    in = nestedIn
    nestedIn.process()
    }

    public func addSignatures(it: Iterator<R>) {
    //            while (it.hasNext())
    //            {
    //                this.signatures.add(it.next());
    //            }
    //
    }

    public func commonInit(processor: OpenPGPMessageProcessor) {
    //            for (R sig : signatures)
    //            {
    //                KeyIdentifier identifier = getKeyIdentifier(sig);
    //                OpenPGPCertificate cert = processor.provideCertificate(identifier);
    //
    //                if (cert != null)
    //                {
    //                    OpenPGPCertificate.OpenPGPComponentKey key = cert.getKey(identifier);
    //                    issuers.put(sig, key);
    //                    initSignature(sig, key, processor);
    //                }
    //            }
    //
    }

    public func verify(processor: //            OpenPGPMessageProcessor): OpenPGPSignature.OpenPGPDocumentSignature {
    //            List<OpenPGPSignature.OpenPGPDocumentSignature> results = new ArrayList<>();
    //            OpenPGPPolicy policy = processor.getImplementation().policy();
    //
    //            for (R sig : signatures)
    //            {
    //                KeyIdentifier keyId = getKeyIdentifier(sig);
    //                OpenPGPCertificate.OpenPGPComponentKey key = issuers.get(keyId);
    //
    //                OpenPGPSignature.OpenPGPDocumentSignature docSig =
    //                    new OpenPGPSignature.OpenPGPDocumentSignature((PGPSignature)sig, key);
    //
    //                try
    //                {
    //                    if (key != null)
    //                    {
    //                        docSig.verify();
    //                    }
    //                    docSig.sanitize(key, policy);
    //                }
    //                catch (PGPException e)
    //                {
    //                    processor.onException(e);
    //                }
    //
    //                results.add(docSig);
    //            }
    //            return results;
    //
    }

    public func addPGPSinatures(it: Iterator<PGPSignature>) {
    //            while (it.hasNext())
    //            {
    //                pgpSignatureList.add(it.next());
    //            }
    //
    }

    public func getKeyIdentifier(sig: PGPOnePassSignature): KeyIdentifier {
    //            // One-pass signatures directly include their key ID
    //            return sig.getKeyIdentifier();
    //
    }

    public func initSignature(sig: PGPOnePassSignature, key: //                                     OpenPGPCertificate.OpenPGPComponentKey, processor: //                                     OpenPGPMessageProcessor) {
    //            // Initialize for one-pass signature verification
    //            sig.init(processor.getImplementation().pgpContentVerifierBuilderProvider(),
    //                key.getPGPPublicKey()
    //            );
    //
    }

    public func update(i: Int8) {
    //            for (PGPOnePassSignature sig : signatures)
    //            {
    //                sig.update(i);
    //            }
    //
    }

}