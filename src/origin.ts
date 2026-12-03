/**
 * The origin an app's ownership proofs name, from what an app calls its domain:
 * an origin (`https://...` or `http://...`) is kept as it is; a bare host is
 * `http://` for localhost and `https://` otherwise.
 */
export function fromDomainToOrigin(domain: string): string {
	if (domain.startsWith('https://') || domain.startsWith('http://')) {
		return domain;
	}
	if (domain === 'localhost' || domain.startsWith('localhost:')) {
		return `http://${domain}`;
	}
	return `https://${domain}`;
}
