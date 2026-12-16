# Stage 11: pool slot cleanup

Always release the bounded semaphore after a handled request, even if socket cleanup raises. This prevents permanent capacity loss on exceptional cleanup paths. The original exception still propagates; queue limits and DNS policies are unchanged. No performance measurements were made.
