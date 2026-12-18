Hopium Lab
==========

This directory contains the two-host lab controller, Linux workers, hbench 2
source, schedules and offline regression tests. Run these commands from
``tools/hopium-lab`` on Linux with Python 3.12, python3-cryptography and Go.

.. code-block:: sh

   sha256sum --check --quiet --ignore-missing SHA256SUMS
   ./lab plan --stage quick
   python3 -B -m unittest discover -s lib -v
   CGO_ENABLED=0 GOAMD64=v1 go test -count=1 src/stream.go src/stream_test.go

The tests use synthetic records for the 1,000-profile cases. To check a
saved run offline, use ``./lab report --input /path/to/run`` on a copy.
The reporter writes its output into that directory.

Portable bundle
---------------

``SHA256SUMS`` is the original checklist for the complete portable bundle.
The source check above skips package-only files. For local smoke tests,
packing or deployment, use the complete bundle in a separate directory.
It includes the pinned executables, libraries, notices, build provenance and
operator guide. Verify every entry there before running ``./lab prepare``.

.. code-block:: sh

   sha256sum --check hopium-lab-final-20261218.tar.gz.sha256
   tar -xzf hopium-lab-final-20261218.tar.gz
   cd hopium-lab
   sha256sum --check --quiet SHA256SUMS
   ./lab prepare

See ``manifest.json`` for the pinned versions and generator build flags.
Keep private inventories, credentials and run data outside the checkout.
Remote execution requires both ``--inventory`` and ``--execute``.
