/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.crypto2.openssl.wrapper.helpers;

import juptune.core.util                  : Result;
import juptune.crypto2.openssl.binding.bn : BIGNUM, BN_new, BN_hex2bn, BN_free;

enum OpenSslError
{
    none,
    error,
}

Result opensslErrorToResult(string context) @nogc nothrow
{
    import core.stdc.string : strlen;

    import juptune.core.ds                      : String;
    import juptune.crypto2.openssl.binding.err  : ERR_error_string_n, ERR_get_error;

    char[128] buffer;
    ERR_error_string_n(ERR_get_error(), &buffer[0], buffer.length);

    return Result.make(
        OpenSslError.error,
        context,
        String(buffer[0..strlen(&buffer[0])])
    );
}