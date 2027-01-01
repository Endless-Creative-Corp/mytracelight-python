#!/usr/bin/env python

"""
MyTraceLight-Python - MyTraceLight SDK for Python
=====================================

**MyTraceLight-Python is an SDK for MyTraceLight.** Check out `GitHub
<https://github.com/Endless-Creative-Corp/mytracelight-python>`_ to find out more.
"""

import os

from setuptools import find_packages, setup

here = os.path.abspath(os.path.dirname(__file__))


def get_file_text(file_name):
    with open(os.path.join(here, file_name)) as in_file:
        return in_file.read()


setup(
    name="mytracelight-sdk",
    version="1.1.0",
    author="MyTraceLight Team and Contributors",
    author_email="hello@mytracelight.my.id",
    url="https://github.com/Endless-Creative-Corp/mytracelight-python",
    project_urls={
        "Documentation": "https://app.mytracelight.my.id/docs",
        "Changelog": "https://github.com/Endless-Creative-Corp/mytracelight-python/blob/main/CHANGELOG.md",
    },
    description="Python client for MyTraceLight (https://mytracelight.my.id)",
    long_description=get_file_text("README.md"),
    long_description_content_type="text/markdown",
    packages=find_packages(exclude=("tests", "tests.*")),
    # PEP 561
    package_data={"mytracelight_sdk": ["py.typed", "SETUP_CHECKLIST.md"]},
    zip_safe=False,
    license_expression="MIT",
    python_requires=">=3.7",
    install_requires=[
        "urllib3>=1.26.11",
        "certifi",
    ],
    extras_require={
        # Only add an extra if our integration needs something additional to
        # work with the framework (a dependency or an extra). For instance,
        # our Flask integration has a hard dependency on blinker.
        "asyncio": ["httpcore[asyncio]==1.*"],
        "flask": ["flask", "blinker>=1.1", "markupsafe"],
        "grpcio": ["grpcio>=1.21.1", "protobuf>=3.8.0"],
        "http2": ["httpcore[http2]==1.*"],
        "opentelemetry-otlp": ["opentelemetry-distro[otlp]>=0.35b0"],
        "pure-eval": ["pure_eval", "executing", "asttokens"],
        "quart": ["quart", "blinker>=1.1"],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Environment :: Web Environment",
        "Intended Audience :: Developers",
        "Operating System :: OS Independent",
        "Programming Language :: Python",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "Programming Language :: Python :: 3.15",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
)
