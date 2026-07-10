// SNIUtil.cj — 自动翻译
// 源: org.bouncycastle.jsse.util.SNIUtil
// 模块: bouncycastle::jsse::util

use bouncycastle::jsse::BCSNIHostName
use bouncycastle::util::IPAddress
use std::collection
use std::net

class SNIUtil {

    static public func getBCSNIHostName(url: URL): BCSNIHostName {
    if (null != url)        {
            String host = url.getHost();
            if (null != host && host.indexOf('.') > 0 && !IPAddress.isValid(host))
            {
                try
                {
                    return new BCSNIHostName(host);
                }
                catch (Exception e)
                {
                    LOG.log(Level.FINER, "Failed to parse BCSNIHostName from URL: " + url, e) {
        ;
                }
            }
    }
    return null
    }

}