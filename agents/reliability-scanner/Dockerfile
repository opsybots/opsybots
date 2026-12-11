# Build context is repo root: `docker build -f agents/reliability-scanner/Dockerfile <repo_root>`
FROM public.ecr.aws/lambda/python:3.12

# Dependencies come from the committed workspace lock, exported by `make lock`. The customer
# zip builder reads this same file, so the two deploy tracks can no longer resolve
# independently: they shipped different boto3 versions from the same commit before (#254).
# The COPY precedes the RUN so the layer cache key is the pinned set itself. A static
# `pip install` line whose RESULT changed underneath it is exactly what went unnoticed.
COPY agents/reliability-scanner/requirements.lock.txt /tmp/requirements.lock.txt
# Pruned in the SAME layer as the install, so what the cache holds is the pruned tree.
COPY tools/build-artifacts/prune_unused.py /tmp/prune_unused.py
RUN pip install --no-cache-dir --require-hashes --target ${LAMBDA_TASK_ROOT} \
      -r /tmp/requirements.lock.txt \
 && python /tmp/prune_unused.py ${LAMBDA_TASK_ROOT}

COPY shared/opsybots_agents/src/opsybots_agents ${LAMBDA_TASK_ROOT}/opsybots_agents
COPY agents/reliability-scanner/src/reliability_scanner ${LAMBDA_TASK_ROOT}/reliability_scanner

CMD ["reliability_scanner.lambda_handler.handler"]
