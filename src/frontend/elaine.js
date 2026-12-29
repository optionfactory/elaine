import { Templates } from "ftl";
import { HttpClient } from "httpc";

class Spinner {
    constructor() {
        this.el = document.querySelector('loading-spinner');
    }
    hide() {
        this.el.setAttribute('hidden', '');
    }
    async show() {
        this.el.removeAttribute('hidden');
        const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
        await sleep(10);
    }
}

class InfiniteScroller {
    constructor(gridSelector, sentinelSelector, templateSelector, spinner, batchSize = 5) {
        this.grid = document.querySelector(gridSelector);
        this.sentinel = document.querySelector(sentinelSelector);
        this.template = Templates.fromSelector(templateSelector);
        this.batchSize = batchSize;
        this.spinner = spinner;
        this.iterator = null;
        this.isFetching = false;

        this.observer = new IntersectionObserver((entries) => {
            if (entries[0].isIntersecting && this.iterator && !this.isFetching) {
                this.renderNextBatch();
            }
        }, { rootMargin: `0px 0px ${window.innerHeight}px 0px` });
    }

    async load(asyncIterator) {
        this.iterator = asyncIterator;
        this.grid.innerHTML = '';
        this.observer.disconnect();
        await this.spinner.show();
        try {
            await this.renderNextBatch();
        } finally {
            this.spinner.hide();
        }
        this.observer.observe(this.sentinel);
    }

    async renderNextBatch() {
        const iterator = this.iterator;
        this.isFetching = true;
        const batch = [];
        try {
            for (let i = 0; i < this.batchSize; i++) {
                const item = await iterator.next();
                if (item.done) break;
                batch.push(item.value);
            }

            if (iterator !== this.iterator) return;

            if (batch.length === 0 && this.grid.children.length === 0) {
                this.grid.innerHTML = '';
                this.observer.unobserve(this.sentinel);
            } else if (batch.length === 0) {
                this.observer.unobserve(this.sentinel);
            } else {
                this.template.withOverlay(batch).appendTo(this.grid);
                // the observer reports only changes: observing again reports a sentinel still in view, so short rows keep loading
                this.observer.unobserve(this.sentinel);
                this.observer.observe(this.sentinel);
            }
        } catch (e) {
            if (iterator !== this.iterator) return;
            this.grid.innerHTML = '<error-box>Failed to load data.</error-box>';
            this.observer.unobserve(this.sentinel);
        } finally {
            if (iterator === this.iterator) {
                this.isFetching = false;
            }
        }
    }
}

const authenticate = async () => {
    const response = await fetch('/api/config');
    if (response.status === 401) {
        window.location.href = '/login';
        await new Promise(() => { });
    }
    const config = await response.json();
    if (config.email) {
        const signOut = document.createElement('a');
        signOut.className = 'sign-out';
        signOut.href = '/logout';
        signOut.title = `Sign out ${config.email}`;
        signOut.setAttribute('aria-label', 'Sign out');
        signOut.innerHTML = '<svg aria-hidden="true"><use href="icons.svg#icon-sign-out"></use></svg>';
        document.querySelector('body > header > nav').after(signOut);
    }
    if (config.steward) {
        const mine = document.createElement('a');
        mine.className = 'mine';
        mine.href = stewardHref(config.steward);
        mine.textContent = 'My projects';
        document.querySelector('body > header > nav').append(mine);
    }
    const http = HttpClient.builder().withRedirectOnUnauthorized('/login').build();
    return { config, http };
}


async function* projects(http, filters, search) {
    let offset = 0;
    const limit = 50;
    while (true) {
        const data = await http.get(`/api/projects`)
            .param("filter", ...filters)
            .param("search", search)
            .param("offset", offset)
            .param("limit", limit)
            .fetchJson();
        for (const item of data) {
            yield withDerivedFields(item);
        }

        if (data.length < limit) {
            break;
        }

        offset += limit;
    }
}

/// Adds convenience fields computed from the raw API payload.
function withDerivedFields(p) {
    const failed_checks = Object.values(p.health ?? {})
        .reduce((sum, checks) => sum + Object.values(checks).filter(s => s === 'failed').length, 0);
    return { ...p, failed_checks };
}



/// Fullscreen modal dialog with a title, close button, and content area.
class Dialog {
    constructor() {
        const host = document.createElement('div');
        host.innerHTML = `
            <dialog>
                <header>
                    <h2></h2>
                    <button type="button" aria-label="Close">&times;</button>
                </header>
                <div></div>
            </dialog>
        `;
        const root = host.querySelector('dialog');
        this.el = root;
        this.titleEl = root.querySelector('header h2');
        this.contentEl = root.querySelector('div');
        root.querySelector('header button').addEventListener('click', () => this.close());
        document.body.appendChild(root);
    }

    open(title, content) {
        if (this.titleEl) this.titleEl.textContent = title ?? '';
        if (typeof content === 'string') {
            this.contentEl.textContent = content;
        } else if (content instanceof Node) {
            this.contentEl.replaceChildren(content);
        }
        this.el.showModal();
    }

    close() {
        this.el.close();
    }

    onClose(callback) {
        this.el.addEventListener('close', callback);
    }
}

/// Highlights the section nav link matching the section currently in view.
function setupNavSpy() {
    const navLinks = document.querySelectorAll('header > nav:nth-of-type(2) a');
    if (navLinks.length === 0) return;
    const sections = [...navLinks].map(a => document.querySelector(a.hash));
    const spy = new IntersectionObserver(entries => {
        for (const entry of entries) {
            if (!entry.isIntersecting) continue;
            navLinks.forEach(a => a.classList.toggle('active', a.hash === `#${entry.target.id}`));
            bringIntoRow(document.querySelector('header > nav:nth-of-type(2) a.active'));
        }
    }, { rootMargin: '-10% 0px -80% 0px' });
    sections.forEach(s => s && spy.observe(s));
}

/// On a phone the links of a row of the top bar do not all fit and the row scrolls: this one goes to its middle, unless
/// it is already in view.
function bringIntoRow(link) {
    if (!link) return;
    const row = link.parentElement;
    const left = link.offsetLeft - row.offsetLeft;
    if (left < row.scrollLeft || left + link.offsetWidth > row.scrollLeft + row.clientWidth) {
        row.scrollLeft = left - (row.clientWidth - link.offsetWidth) / 2;
    }
}

// once the fonts are in: before, the row is as wide as its fallback font makes it
document.fonts.ready.then(() => bringIntoRow(document.querySelector('body > header > nav a[aria-current]')));

/// Hides the rows of the table in `selector` past the first `count` behind a "show all" button; a table in a
/// scroll-box counts, the tables nested deeper (the details of an image) do not.
function showFirstRows(selector, count = 50) {
    const grid = document.querySelector(selector);
    const rows = [...grid.querySelectorAll(':scope > table > tbody > tr, :scope > scroll-box > table > tbody > tr')];
    if (rows.length <= count) return;
    rows.slice(count).forEach(tr => tr.hidden = true);
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'show-all';
    button.textContent = `Show all ${rows.length}`;
    button.addEventListener('click', () => {
        rows.forEach(tr => tr.hidden = false);
        button.remove();
    });
    const table = rows[0].closest('table');
    (table.parentElement.closest('scroll-box') ?? table).after(button);
}

/// The page of a repository, and of a steward as their manifests write them.
const repositoryHref = name => `repository.html#${encodeURIComponent(name)}`;
const stewardHref = steward => `steward.html#${encodeURIComponent(steward)}`;

/// "3 months ago", "just now": for tables; `exactTime` goes in the title, for the hover.
function relativeTime(iso) {
    if (!iso) return 'never';
    const seconds = (Date.now() - new Date(iso).getTime()) / 1000;
    const units = [['year', 31557600], ['month', 2629800], ['day', 86400], ['hour', 3600], ['minute', 60]];
    for (const [unit, size] of units) {
        const count = Math.floor(seconds / size);
        if (count >= 1) return `${count} ${unit}${count > 1 ? 's' : ''} ago`;
    }
    return 'just now';
}

function exactTime(iso) {
    return iso ? new Date(iso).toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : '';
}

/// Six months without a commit is worth a look, a year on an active repository first; an end-of-life or unmaintained
/// repository is expected to be stale.
function staleMark(months, lifecycle) {
    if (months <= 6 || lifecycle === 'end-of-life' || lifecycle === 'unmaintained') {
        return '';
    }
    if (months > 12 && lifecycle === 'active') {
        return 'filled';
    }
    return 'attention';
}

/// `distance` compares the deployed commit with the default branch: a commit made elsewhere is not only behind it.
function distanceText(distance) {
    if (!distance) return '';
    const commits = count => `${count} ${count === 1 ? 'commit' : 'commits'}`;
    const behind = `${commits(distance.behind)} behind the default branch`;
    if (distance.ahead > 0) {
        const own = `not on the default branch, ${commits(distance.ahead)} of its own`;
        return distance.behind > 0 ? `${own} and ${behind}` : own;
    }
    return distance.behind > 0 ? behind : 'up to date with the default branch';
}

/// A deploy of the repository at `html_url`, as the pages show it.
const deployView = (html_url, d) => ({
    scope: d.scope,
    deployed_at: d.deployed_at,
    deployed_relative: relativeTime(d.deployed_at),
    deployed_exact: exactTime(d.deployed_at),
    by: d.deployed_by ? ` by ${d.deployed_by}` : '',
    partial: d.partial.join(', '),
    commit_href: `${html_url}/commit/${d.commit}`,
    short_commit: d.commit.slice(0, 7),
    distance_text: distanceText(d.distance),
    hosts_text: d.hosts.length > 0 ? `On ${d.hosts.join(', ')}` : 'The tag names no host.',
});

export { Spinner, InfiniteScroller, authenticate, projects, Dialog, setupNavSpy, showFirstRows, repositoryHref, stewardHref, relativeTime, exactTime, staleMark, deployView }

/// What each kind of committed secret is called.
export const SECRET_KINDS = {
    'private-key': 'private key in clear',
    'terraform-state': 'Terraform state with a readable secret',
};

/// What a library is in the stack of the scanner that found it.
export const LIBRARY_TYPES = {
    maven: 'Maven library',
    npm: 'npm package',
    rust: 'Rust crate',
    go: 'Go module',
};
