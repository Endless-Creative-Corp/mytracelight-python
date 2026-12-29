# Contributing to MyTraceLight SDK for Python

We welcome contributions to `mytracelight-python` by the community.

This file outlines the process to contribute to the SDK itself. The documentation is at https://app.mytracelight.my.id/docs.

## Table of Contents

- [How to Report a Problem](#how-to-report-a-problem)
- [Submitting Changes](#submitting-changes)
- [Development Environment](#development-environment)
- [Running Tests](#running-tests)
- [Debugging](#debugging)
- [Adding a New Integration](#adding-a-new-integration)
- [Releasing a New Version](#releasing-a-new-version)

## How to Report a Problem

Open an [issue](https://github.com/Endless-Creative-Corp/mytracelight-python/issues).

## Submitting Changes

### Before You Start

1. **Find or create an issue.** Every contribution must be tied to a GitHub issue. If one doesn't exist, open one describing the problem or feature.
2. **Discuss your approach with a maintainer.** Comment on the issue and wait for a maintainer to respond before you start working. This avoids wasted effort on both sides.
3. **Check the assignee.** If the issue is already assigned to someone else, coordinate with them in the issue before starting work.

PRs that don't meet these requirements may be closed.

### Making Your Contribution

- Fork the `mytracelight-python` repo and prepare your changes.
- Add tests for your changes to `tests/`.
- Run tests and make sure all of them pass.
- Submit a pull request, referencing the issue(s) your changes address. Please follow our [commit message format](https://www.conventionalcommits.org/) when naming your pull request.

### Pull Request Requirements

To maintain the quality of contributions, we ask the following of non-maintainers:

- **Issue reference required.** Your PR body must reference a GitHub issue of this repository (e.g. `#123` or a full GitHub issue URL).
- **Prior discussion required.** The referenced issue must show a conversation between you and a maintainer.
- **Respect existing assignees.** If the referenced issue is assigned to someone other than you, the PR will be closed. Coordinate in the issue first.
- **All PRs must be created as drafts.**

Mark your PR as "Ready for review" once:

- CI passes
- The PR description is complete (what, why, and links to relevant issues)
- You've personally reviewed your own changes

A PR should do one thing well. Don't mix functional changes with unrelated refactors or cleanup. Smaller, focused PRs are easier to review, reason about, and revert if needed.

### AI Use

You are welcome to use whatever tools you prefer for making a contribution. However, any changes you propose have to be reviewed and tested by you, a human, first, before you submit a pull request with them for the MyTraceLight team to review. If we feel like that didn't happen, we will close the PR outright. For example, we won't review visibly AI-generated PRs from an agent instructed to look for and "fix" open issues in the repo.

## Development Environment

### Set up Python

Make sure that you have Python 3 installed. Version 3.7 or higher is required to run style checkers on prek.

On macOS, we recommend using `brew` to install Python. For Windows, we recommend an official [python.org](https://www.python.org/downloads/) release.

### Fork and Clone the Repo

Before you can contribute, you will need to [fork the `mytracelight-python` repository](https://github.com/Endless-Creative-Corp/mytracelight-python/fork). Then, clone the forked repository to your local development environment.

### Development Tooling

We use [uv](https://docs.astral.sh/uv/) to manage the project's virtual environment and dev dependencies. Install uv following the [official instructions](https://docs.astral.sh/uv/getting-started/installation/), then run:

```bash
cd mytracelight-python
uv sync
```

Invoke commands via `uv run <cmd>` (e.g. `uv run tox -e py3.14-common`).

#### Linting / Formatting

We use `ruff` to lint and format our code. Use the following commands:

```
uv run ruff check --fix tests mytracelight_sdk
uv run ruff format tests mytracelight_sdk
```

#### Typing

We use `mypy` for typing our codebase. Use the following command to typecheck the source and the tests:

```
uv run --group typing mypy
```

##### Install Coding Style Prek Hooks

`prek` is included in the project's dev dependencies (installed by `uv sync`). Register the git hooks with:

```bash
uv run prek install --prepare-hooks -f
```

Now, prek will automatically lint your changes with `ruff`.


### Install `mytracelight-python` in Editable Mode

Install `mytracelight-python` in [editable mode](https://pip.pypa.io/en/latest/topics/local-project-installs/#editable-installs). This will make any changes you make to the SDK code locally immediately effective without you having to reinstall or copy anything.

```bash
pip install -e .
```

or

```bash
uv add --editable .
```

**Hint:** Sometimes you need a sample project to run your new changes to `mytracelight-python`. In this case install the sample project in the same virtualenv and you should be good to go.


## Running Tests

We test against a number of Python language and library versions, which are automatically generated and stored in the [tox.ini](tox.ini) file. The `envlist` defines the environments you can choose from when running tests, and correspond to package versions and environment variables. The `TESTPATH` environment variable, in turn, determines which tests are run.

`uv` manages both `tox` (installed as a dev dependency via `uv sync`) and the Python interpreters used by each tox environment — you don't need to install them yourself. Invoke tox via `uv run tox ...`.

An environment consists of the Python major and minor version and the library name and version. The exception to the rule is that you can provide `common` instead of the library information. The environments tied to a specific library usually run the corresponding test suite, while `common` targets all tests but skips those that require uninstalled dependencies.

To list all tox environments:

```bash
uv run tox -l
```

To run Celery tests for version v5.5.3 of its Python library using a 3.12 interpreter, use

```bash
uv run tox -e py3.12-celery-v5.5.3
```

or to use the `common` environment, run

```bash
uv run tox -e py3.12-common
```

To run a specific file:

```bash
TESTPATH=tests/integrations/logging/test_logging.py uv run tox -e py3.12-common
```

To select specific tests, you can forward arguments to `pytest` like so

```bash
uv run tox -e py3.12-celery-v5.5.3 -- -k test_simple_with_performance
```

In general, you use

```bash
TESTPATH=<file_path> uv run tox -e <tox_env> -- <pytest_args>
```

## Debugging

Normal Python breakpoints using `breakpoint()` will drop you into `pdb` by default.
To inspect C applications like uWSGI or extension module code at runtime, `lldb` is useful.
For example, to debug a Django application that interfaces with uWSGI, build uWSGI with debug symbols using

```bash
CFLAGS="-g -O0" python uwsgiconfig.py --build
```

and then run the Django app with `lldb` using a command analogous to the following (with paths updated)

```bash
lldb -- ../../uwsgi/uwsgi --pythonpath "$PWD/.venv/lib/python3.14/site-packages" \
  --http :8000 \
  --module mysite.wsgi:application \
  --home "$PWD/.venv" \
  --need-app \
```

### Troubleshooting "module not found" error in relation to the `mytracelight-sdk` when it's installed in editable mode

If you are trying to debug a Django application such as that described above, and have the MyTraceLight SDK installed in editable mode in the Django project, you will likely encounter this error because the editable package is not being found in the uWSGI's python path. To fix this, the above command needs to be updated to include a `--pythonpath` argument that passes in where your local `mytracelight-python` codebase is:

```bash
lldb -- ../../uwsgi/uwsgi --pythonpath "$PWD/.venv/lib/python3.14/site-packages" \
  --pythonpath "<path-to-local-mytracelight-python-directory>" \
  --http :8000 \
  --module mysite.wsgi:application \
  --home "$PWD/.venv" \
  --need-app \
```


## Adding a New Integration

### SDK Contract

The SDK runs as part of users' applications. Users do not expect their application to crash, the SDK to mutate object references, the SDK to swallow their exceptions, leaked file descriptors to eat their memory, SDK-initiated database requests, or the SDK to alter the signature of functions or coroutines.

So this means you should write the ugly code in the library to work around this?
Well, there's another consequence of running on thousands of applications. Maintenance burden is higher than for application code, because all code paths of the SDK are hit across the enormous variety of applications the SDK finds itself in. The diversity includes different CPython versions, permutations of package versions, and operating systems.
And once something you write is out there, you cannot change or remove it from the SDK without good reason.

What's the concrete advice when writing a new integration?

### Requirements

1. Are you supporting a product feature? Then ensure that product expectations are clearly documented.

2. Confirm that all span, breadcrumb, log or metric attributes are defined in `SPANDATA` in `mytracelight_sdk/consts.py`.

3. Ensure that the **semantics** of the attribute are clear. If the attribute is not uniquely defined, do not add it.
- For instance, do not attach a request model to an agent invocation span. On the other hand, a default request model can be well-defined.

### Code

0. Document why you're patching or hooking into something.
  - Even if it's just to say that you're creating and managing a certain type of span in the patch, that's valuable.
  - It should be clear what span is created and exited where and which patches apply which attributes on a given span.

1. Do you even need to add this attribute on this span?
  - Be intentional with supporting product features. Only add what's necessary, or **be very sure that your addition provides value**. Decisions about what data lives on what types of spans are hard to undo, and limits future design space.

2. Avoid setting arbitrary objects.
  - In line with the point above, prefer using an include-list of valuable entries when setting a dictionary attribute. Otherwise, tests will break again and again.

3. Instrument all application instances by default. Prefer global signals/patches.
  - Patching instances is just harder. Your patches may unexpectedly not apply to some instances, or unexpectedly be applied multiple times.

4. Don't make the user pass anything to your integration for anything to work. Aim for zero configuration.
  - Users tend to only consult the documentation when something goes wrong. So the default values for integration options must lead to the best out-of-the-box experience for the majority of users.

5. Re-use code, but only when it makes sense.
  - Think about future evolution of the library and your integration.
  - If you're patching two internal methods that are similar but will diverge with time, don't force a common patch.
  - If the shared SDK logic will diverge for two patches, just don't force them through a common path in the first place.
  - If your shared code path has a bunch of conditionals today or will have a ton of conditionals in the future, that's the sign to not stick to DRY.

6. Be explicit.
  - You're developing against a library, and that library uses specific types.
  - If you use `hasattr()` or `getattr()` to gate logic, you must verify the code path for all types that have this attribute (and Python has duck typing).
  - If you use `type().__name__` to gate logic, you must verify the behavior for all types with a given name (and Python has duck typing).
  - So just use `isinstance()`.

7. Heuristics will bite you later.
  - If something you write is best-effort, make sure there are no better alternatives.

8. Obsess about the unhappy path.
  - Users are interested in seeing what went wrong when something doesn't work. The code in the `except` block should not be an afterthought.
  - Let exceptions bubble-up as far as possible when reporting unhandled exceptions.
  - Preserve the user's original exception. Python chains exceptions when code in a `except` block throws, so if a `except` block in the SDK throws, the SDK exception takes the foreground.
  - Please don't report exceptions that are caught further up in the library's call chain as unhandled.

9. Make sure your changes don't break end user contracts. The SDK should never alter the expected behavior of the underlying library or framework from the user's perspective and it shouldn't have any side effects.
  - For example, it shouldn't open new connections or evaluate lazy queries early.

10. Be defensive, but don't add dead code.
  - Don't assume the code you're patching will stay the same forever, especially if it's an internal function. Allow for future variability whenever it makes sense.
  - Dead code adds cognitive overhead when reasoning about code, so don't account for impossible scenarios.

11. Write tests, but don't write mocks.
  - Aim for end-to-end tests, not unit tests.
  - Don't call private SDK stuff directly, just use the patched library in a way that triggers the patch.
  - Mocks are _very expensive_ to maintain, particularly when testing patches for fast-moving libraries.
  - Consider the minimum versions supported, and document in `_MIN_VERSIONS` in `integrations/__init__.py`.
  - Create a new folder in `tests/integrations/`, with an `__init__` file that skips the entire suite if the package is not installed.
  - Add the test suite to the script generating our test matrix. See [`scripts/populate_tox/README.md`](scripts/populate_tox/README.md#add-a-new-test-suite).

12. Be careful patching decorators
  - Does the library's decorator apply to sync or async functions?
  - Some decorators can be applied to classes and functions, and both with and without arguments. Make sure you handle and test all applicable cases.

13. Avoid registering a new client or the like. The user drives the client, and the client owns integrations.

14. Allow the user to turn off the integration by changing the client. Check `mytracelight_sdk.get_client().get_integration(MyIntegration)` from within your signal handlers or patches to see if your integration is still active before you do anything impactful (such as sending an event). If it's not active, the patch my be no-op.

### Document

Describe the integration, its options and the data it collects in the docstring of the integration class, and add an entry to [CHANGELOG.md](CHANGELOG.md).


## Releasing a New Version

- All the changes that should be released must be on the `main` branch, and every commit should follow the [commit message format](https://www.conventionalcommits.org/).
- Set the new version in `setup.py`, `docs/conf.py` and `mytracelight_sdk/consts.py`, and add a section for it to `CHANGELOG.md`.
- Push a tag with the version and a `v` prefix (for example `v1.0.0`). The [release workflow](.github/workflows/release.yml) runs the tests, builds and checks the packages, and publishes them. Run the workflow by hand with `dry_run` to build and check only.

### Versioning Policy

This project follows [semver](https://semver.org/), with three additions:

- Semver says that major version `0` can include breaking changes at any time. Still, it is common practice to assume that only `0.x` releases (minor versions) can contain breaking changes while `0.x.y` releases (patch versions) are used for backwards-compatible changes (bugfixes and features). This project also follows that practice.

- All undocumented APIs are considered internal. They are not part of this contract.

- Certain features (e.g. integrations) may be explicitly called out as "experimental" or "unstable" in the documentation. They come with their own versioning policy described in the documentation.

We recommend to pin your version requirements against `1.x.*` or `1.x.y`.
Either one of the following is fine:

```
mytracelight-sdk>=1.0.0,<2.0.0
mytracelight-sdk==1.0.0
```

A major release `N` implies the previous release `N-1` will no longer receive updates. We generally do not backport bugfixes to older versions unless they are security relevant. However, feel free to ask for backports of specific commits on the bugtracker.
