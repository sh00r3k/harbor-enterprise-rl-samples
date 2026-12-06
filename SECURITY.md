# Security policy for harbor-enterprise-rl-samples

## Threat model

The candidate controls the files in its task workspace. The evaluator owns the verifier, the reference repair and the reward output. A build context containing evaluator files would invalidate the score. Build from the task's `environment/` directory and mount the verifier separately at scoring time.

Network isolation applies at execution time. Image construction still trusts the base image and build inputs. Run unfamiliar images on an isolated evaluation host, keep host credentials outside mounts, and use a fresh reward directory for each run. The canary helps track provenance. It provides no access control.

## Reporting a vulnerability

Email [sh00r3k@gmail.com](mailto:sh00r3k@gmail.com) with the affected revision, the boundary crossed, the observed impact and a minimal example using synthetic data. Keep identifying records and credentials out of the report. Coordinate disclosure privately while the maintainer evaluates a fix.
