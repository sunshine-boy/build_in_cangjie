// OpenPGPDetachedSignatureProcessor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPDetachedSignatureProcessor
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPObjectFactory
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureException
use bouncycastle::openpgp::PGPSignatureList
use bouncycastle::openpgp::PGPUtil
use std::collection
use std::io

class OpenPGPDetachedSignatureProcessor {

    public func addSignatures(inputStream: InputStream): OpenPGPDetachedSignatureProcessor {
    let decoderStream: InputStream = PGPUtil.getDecoderStream(inputStream)
    let pIn: BCPGInputStream = BCPGInputStream.wrap(decoderStream)
    let objFac: PGPObjectFactory = implementation.pgpObjectFactory(pIn)
    var next: Any
    while ((next = objFac.nextObject()) != null)        {
            if (next instanceof PGPSignatureList)
            {
                addSignatures((PGPSignatureList)next);
            }
            else if (next instanceof PGPSignature)
            {
                addSignature((PGPSignature)next) {
        }
    }
    return this
    }

    public func addSignature(signature: PGPSignature): OpenPGPDetachedSignatureProcessor {
    pgpSignatures.append(signature)
    return this
    }

    public func addVerificationCertificate(certificate: OpenPGPCertificate): OpenPGPDetachedSignatureProcessor {
    this.certificatePool.addItem(certificate)
    return this
    }

    public func verifyNotBefore(date: Date): OpenPGPDetachedSignatureProcessor {
    this.verifyNotBefore = date
    return this
    }

    public func verifyNotAfter(date: Date): OpenPGPDetachedSignatureProcessor {
    this.verifyNotAfter = date
    return this
    }

    public func process(inputStream: InputStream): OpenPGPSignature.OpenPGPDocumentSignature {
    let documentSignatures: OpenPGPSignature.OpenPGPDocumentSignature = ArrayList()
    var it = pgpSignatures.iterator()
    while (it.hasNext()) {
        it.next()
        // Match up signatures with certificates
        certificates            KeyIdentifier identifier = OpenPGPSignature.getMostExpressiveIdentifier(signature.getKeyIdentifiers())
        if (identifier == null) {
            // Missing issuer -> ignore sig
                continue;
        }
        let certificate: OpenPGPCertificate = certificatePool.provide(identifier)
        if (certificate == null) {
            // missing cert -> ignore sig
                continue;
        }
        OpenPGPCertificate.OpenPGPComponentKey signingKey = certificate.getKey(identifier)
        if (signingKey == null) {
            // unbound signing subkey -> ignore sig
                continue;
        }
        // Initialize signatures with verification key
        ification key            try            {
                signature.init(implementation.pgpContentVerifierBuilderProvider(), signingKey.getPGPPublicKey());
            }
        catch (PGPException e)            {
                if (exceptionCallback != null)
                {
                    exceptionCallback.onException(e);
                }
                continue;
            }
        OpenPGPSignature.OpenPGPDocumentSignature sig =                new OpenPGPSignature.OpenPGPDocumentSignature(signature, signingKey)
        try            {
                // sanitize signature (required subpackets, check algorithm policy...)
                sig.sanitize(signingKey, policy);
            }
        catch (PGPSignatureException e)            {
                if (exceptionCallback != null)
                {
                    exceptionCallback.onException(e);
                }
                continue;
            }
        // check allowed date range
        ed date range            if (!sig.createdInBounds(verifyNotBefore, verifyNotAfter))            {
                continue;
            }
        // sig qualifies for further processing :)
        processing :)            documentSignatures.append(sig)
        )        {
            PGPSignature signature = (PGPSignature
    }
    // Process plaintext
    plaintext        byte[] buf = new byte[2048];        int r;        while ((r = inputStream.read(buf)) != -1)        {
            for (Iterator it = documentSignatures.iterator(); it.hasNext(); )
            {
                ((OpenPGPSignature.OpenPGPDocumentSignature)it.next()).getSignature().update(buf, 0, r);
            }
        }
    // Verify signatures
    ignatures        for (Iterator it = documentSignatures.iterator()
    it.hasNext()
    )        {
            try
            {
                // verify the signature. Correctness can be checked via
                ((OpenPGPSignature.OpenPGPDocumentSignature)it.next()).verify();
            }
            catch (PGPException e)
            {
                if (exceptionCallback != null)
                {
                    exceptionCallback.onException(e);
                }
            }
        }
    return documentSignatures
    }

    public func setExceptionCallback(callback: OpenPGPMessageProcessor.PGPExceptionCallback): OpenPGPDetachedSignatureProcessor {
    this.exceptionCallback = callback
    return this
    }

}