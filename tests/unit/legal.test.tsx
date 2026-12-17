import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { LegalPage } from '@/components/legal-page';
import { buildPrivacy, privacy } from '@/content/privacy';
import { site } from '@/content/site';
import { terms } from '@/content/terms';

describe('legal pages', () => {
  it.each([
    ['privacy', privacy.title, privacy.lastUpdated, privacy.sections],
    ['terms', terms.title, terms.lastUpdated, terms.sections],
  ] as const)(
    '%s has one h1, ordered h2s and the shared last-updated date',
    (_name, title, date, sections) => {
      render(<LegalPage title={title} lastUpdated={date} sections={sections} />);

      expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
      expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(title);
      expect(screen.getByText(`Last updated: ${date}`)).toBeInTheDocument();
      const headings = screen.getAllByRole('heading', { level: 2 }).map((node) => node.textContent);
      expect(headings).toEqual(sections.map((section) => section.heading));
    },
  );

  it('renders the back-to-home link last in main content, just before the footer', () => {
    const { container } = render(
      <LegalPage
        title={privacy.title}
        lastUpdated={privacy.lastUpdated}
        sections={privacy.sections}
      />,
    );
    const main = container.querySelector('main');
    const back = Array.from(main?.querySelectorAll('a') ?? []).at(-1);
    const heading = main?.querySelector('h1');
    expect(back).toHaveAttribute('href', '/');
    expect(back).toHaveTextContent(site.backToHome);
    expect(back).toHaveClass('min-h-11');
    expect(
      heading && back && heading.compareDocumentPosition(back) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(main?.nextElementSibling?.tagName).toBe('FOOTER');
  });

  it('renders external links with rel="noopener noreferrer"', () => {
    const { container } = render(
      <LegalPage
        title={privacy.title}
        lastUpdated={privacy.lastUpdated}
        sections={privacy.sections}
      />,
    );
    const external = [...container.querySelectorAll('a[href^="https://"]')];
    expect(external.length).toBeGreaterThan(0);
    for (const link of external) {
      expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    }
  });

  it('links only to the verified websites and states retention and logging accurately', () => {
    const { container } = render(
      <LegalPage
        title={privacy.title}
        lastUpdated={privacy.lastUpdated}
        sections={privacy.sections}
      />,
    );
    const main = container.querySelector('main');
    const links = [...(main?.querySelectorAll('a[href^="https://"]') ?? [])];
    expect(links.map((link) => link.getAttribute('href'))).toEqual([
      'https://www.virustotal.com',
      'https://upstash.com',
    ]);
    expect(container).toHaveTextContent(
      'VirusTotal’s and Upstash’s own terms and privacy notices are on their websites.',
    );
    expect(container).toHaveTextContent('on our server and in a Redis database hosted by Upstash');
    expect(container).toHaveTextContent('Cache keys are hashed.');
    expect(container).toHaveTextContent('held in Redis as a keyed hash (never the raw address)');
    expect(container).toHaveTextContent(
      'If Redis is temporarily unavailable, they are held in server memory only while that serverless instance stays warm.',
    );
    expect(container).toHaveTextContent('Our hosting provider (Vercel) may also log requests');
    expect(container).toHaveTextContent('Our own application error logs contain only');
  });

  it('omits Upstash and describes memory-only behavior without Redis', () => {
    const content = buildPrivacy({ redisConfigured: false });
    const { container } = render(
      <LegalPage
        title={content.title}
        lastUpdated={content.lastUpdated}
        sections={content.sections}
      />,
    );
    expect(container).not.toHaveTextContent('Upstash');
    expect(container).toHaveTextContent('on our server only.');
    expect(container).toHaveTextContent(
      'held in server memory while the serverless instance stays warm',
    );
    const links = [...container.querySelectorAll('main a[href^="https://"]')];
    expect(links.map((link) => link.getAttribute('href'))).toEqual(['https://www.virustotal.com']);
  });

  it('shows the configured contact email on both legal pages', () => {
    const email = 'hasee2b@gmail.com';
    expect(site.contactEmail).toBe(email);

    for (const content of [privacy, terms]) {
      const { unmount } = render(
        <LegalPage
          title={content.title}
          lastUpdated={content.lastUpdated}
          sections={content.sections}
          contactEmail={site.contactEmail}
        />,
      );
      expect(screen.getByRole('heading', { name: 'Contact' })).toBeInTheDocument();
      expect(screen.getByRole('link', { name: email })).toHaveAttribute('href', `mailto:${email}`);
      unmount();
    }
  });

  it('shows the Contact section only when an email is provided', () => {
    const { rerender } = render(
      <LegalPage
        title={privacy.title}
        lastUpdated={privacy.lastUpdated}
        sections={privacy.sections}
      />,
    );
    expect(screen.queryByRole('heading', { name: 'Contact' })).not.toBeInTheDocument();

    rerender(
      <LegalPage
        title={privacy.title}
        lastUpdated={privacy.lastUpdated}
        sections={privacy.sections}
        contactEmail="hello@example.com"
      />,
    );
    expect(screen.getByRole('heading', { name: 'Contact' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'hello@example.com' })).toHaveAttribute(
      'href',
      'mailto:hello@example.com',
    );
  });

  it('derives the retention text from MAX_RETENTION_SECONDS', async () => {
    vi.resetModules();
    vi.doMock('@/lib/constants', async () => {
      const actual = await vi.importActual<Record<string, unknown>>('@/lib/constants');
      return { ...actual, MAX_RETENTION_SECONDS: 7200 };
    });
    try {
      const fresh = await import('@/content/privacy');
      const text = fresh.privacy.sections.map((section) => section.paragraphs.join(' ')).join(' ');
      expect(text).toContain('up to 2 hours');
    } finally {
      vi.resetModules();
    }
  });

  it('derives the IP window text from RATE_LIMITS', async () => {
    vi.resetModules();
    vi.doMock('@/lib/constants', async () => {
      const actual = await vi.importActual<Record<string, unknown>>('@/lib/constants');
      return {
        ...actual,
        RATE_LIMITS: { submit: { windowMs: 120_000, maxRequests: 3 } },
      };
    });
    try {
      const fresh = await import('@/content/privacy');
      const text = fresh.privacy.sections.map((section) => section.paragraphs.join(' ')).join(' ');
      expect(text).toContain('for up to 2 minutes');
    } finally {
      vi.resetModules();
    }
  });

  it('changes the stated numbers when a shared constant is mocked', async () => {
    vi.resetModules();
    vi.doMock('@/lib/constants', async () => {
      const actual = await vi.importActual<Record<string, unknown>>('@/lib/constants');
      return { ...actual, UPLOAD_MAX_BYTES: 999, HASH_MAX_BYTES: 777 };
    });
    try {
      const fresh = await import('@/content/privacy');
      const text = fresh.privacy.sections.map((section) => section.paragraphs.join(' ')).join(' ');
      expect(text).toContain('999 B');
      expect(text).toContain('777 B');
    } finally {
      vi.resetModules();
    }
  });
});
