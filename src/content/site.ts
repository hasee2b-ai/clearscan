export interface NavLink {
  readonly label: string;
  readonly href: string;
}

export const LEGAL_LAST_UPDATED = '2026-12-01';

export interface SiteContent {
  readonly name: string;
  readonly siteName: string;
  readonly defaultTitle: string;
  readonly titleTemplate: string;
  readonly description: string;
  readonly heroHeading: string;
  readonly tagline: string;
  readonly navLinks: readonly NavLink[];
  readonly backToHome: string;
  readonly scanNote: string;
  readonly notAffiliated: string;
  readonly copyright: (year: number) => string;
  readonly contactEmail: string | null;
}

export const site: SiteContent = {
  name: 'Clearscan',
  siteName: 'Clearscan',
  defaultTitle: 'Free file and URL malware checks',
  titleTemplate: '%s | Clearscan',
  description:
    'Check a file, hash or URL for malware with Clearscan. Reports come from VirusTotal; known files are checked by fingerprint before any upload.',
  heroHeading: 'Check any file or URL for malware',
  tagline:
    'Results come from VirusTotal, which compares what you submit against many security engines.',
  // Hash-only hrefs are forbidden: the header appears on every page, so a bare
  // #hash would resolve against /privacy and /terms instead of the home page.
  navLinks: [
    { label: 'How it works', href: '/#how-it-works' },
    { label: 'FAQ', href: '/#faq' },
  ],
  backToHome: 'Back to home',
  scanNote:
    'Looking up a hash or checking a file sends only its fingerprint to VirusTotal. Uploaded files and submitted URLs are shared with VirusTotal and its security partners.',
  notAffiliated: 'Not affiliated with VirusTotal.',
  copyright: (year) => `© ${String(year)} Clearscan`,
  contactEmail: 'hasee2b@gmail.com',
};
