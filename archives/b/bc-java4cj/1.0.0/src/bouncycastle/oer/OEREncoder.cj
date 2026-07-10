// OEREncoder.cj — 自动翻译
// 源: org.bouncycastle.oer.OEREncoder
// 模块: bouncycastle::oer

use bouncycastle::asn1::ASN1Encodable
use std::io

class OEREncoder {

    static public func toByteArray(encodable: ASN1Encodable, oerElement: Element): Array<Int8> {
    try        {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            new OEROutputStream(bos).write(encodable, oerElement);
            bos.flush();
            bos.close();
            return bos.toByteArray();
        }
    catch (Exception ex)        {
            throw new IllegalStateException(ex.getMessage(), ex);
        }
    }

    static public func toByteArrayLogging(encodable: ASN1Encodable, oerElement: OERDefinition.Element): Array<Int8> {
    //        try
    //        {
    //            ByteArrayOutputStream bos = new ByteArrayOutputStream();
    //            new OEROutputStream(new FilterOutputStream(bos)
    //            {
    //                @Override
    //                public void write(int b)
    //                    throws IOException
    //                {
    //                    System.out.print(Hex.toHexString(new byte[]{(byte)(b & 0xFF)}));
    //                    super.write(b);
    //                }
    //
    //                @Override
    //                public void write(byte[] b)
    //                    throws IOException
    //                {
    //                    System.out.print(Hex.toHexString(b));
    //                    super.write(b);
    //                }
    //
    //                @Override
    //                public void write(byte[] b, int off, int len)
    //                    throws IOException
    //                {
    //                    Hex.toHexString(b, 0, len);
    //                    super.write(b, off, len);
    //                }
    //            })
    //            {
    //                {
    //                    debugOutput = new PrintWriter(System.out);
    //                }
    //            }.write(encodable, oerElement);
    //            bos.flush();
    //            bos.close();
    //            return bos.toByteArray();
    //        }
    //        catch (Exception ex)
    //        {
    //            throw new IllegalStateException(ex.getMessage(), ex);
    //        }
    //
    }

    public func write(b: Int64) {
    //                    System.out.print(Hex.toHexString(new byte[]{(byte)(b & 0xFF)}));
    //                    super.write(b);
    //
    }

}