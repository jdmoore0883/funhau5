// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 jdmoore0883
//
// rpcd plugin of the Funhau5 firewall module (rpcd-mod-ucode): one method,
// funhau5.set_operator {name, hash}, which sets the operator's login (rpcd's
// login section f5_operator, the one build makes) to a $5$ or $6$ crypt
// hash. rpcd checks a login's stored hash at every login, so it takes effect
// at once. The module's own login may call this and nothing else of rpcd's
// settings (acl.json): it can't change its own access list this way.

'use strict';

import { cursor } from 'uci';

const SECTION = 'f5_operator';
const HASH = /^\$[56]\$[.\/0-9A-Za-z$]{8,120}$/;
const NAME = /^[a-z_][a-z0-9_-]{0,31}$/;

return {
	funhau5: {
		set_operator: {
			args: { name: 'name', hash: 'hash' },
			call: function(req) {
				const name = req.args.name, hash = req.args.hash;
				if (type(name) != 'string' || !match(name, NAME))
					return { error: 'name: not a user name' };
				if (type(hash) != 'string' || !match(hash, HASH))
					return { error: 'hash: not a $5$ or $6$ crypt hash' };
				const c = cursor();
				if (c.get('rpcd', SECTION) != 'login')
					return { error: 'no operator login' };
				if (c.get('rpcd', SECTION, 'username') != name)
					return { error: 'the operator login has another name' };
				if (c.get('rpcd', SECTION, 'password') == hash)
					return { changed: false };
				if (!c.set('rpcd', SECTION, 'password', hash) || !c.commit('rpcd'))
					return { error: 'could not save' };
				return { changed: true };
			}
		}
	}
};
