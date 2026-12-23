"""Only signal the consumer after the latest stable tag passed installed-release."""
import json
import os
import re
import subprocess

from release_recovery import tag_source


def verify(repository, run_id, api):
    if not re.fullmatch(r'[1-9][0-9]{0,19}', run_id):
        raise ValueError('Expected a numeric tag run ID')
    path = f'actions/runs/{run_id}'
    run = api(path)
    if run['conclusion'] != 'success':
        raise ValueError('The tag run must have succeeded')
    jobs = api(path + '/jobs?filter=latest&per_page=100')['jobs']
    tag, revision = tag_source(run, jobs, repository)
    if not any(j['name'] == 'installed-release' and j['conclusion'] == 'success' for j in jobs):
        raise ValueError('Missing installed release verification')
    release = api('releases/latest')
    if (release['draft'] or release['prerelease'] or release['tag_name'] != tag
            or not release['published_at']):
        raise ValueError('Expected the latest published stable release')
    for prefix in ('', 'sdk/go/'):
        if api(f'commits/refs/tags/{prefix}{tag}')['sha'] != revision:
            raise ValueError('Release and Go SDK tags must match the verified commit')
    return tag, revision


if __name__ == '__main__':
    repo = os.environ['GITHUB_REPOSITORY']

    def request(route):
        return json.loads(subprocess.check_output(['gh', 'api', f'repos/{repo}/{route}']))

    print('Verified', *verify(repo, os.environ['TAG_RUN'], request))
