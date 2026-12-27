sources += 'preload.c'

deps += 'kernel'
deps += 'socket'

# We interpose libc and call our own ppoll(), ...: bound locally, they hit the
# always_inline wrappers of _FORTIFY_SOURCE. And our calls into ourselves
# aren't on the packet path
c_args += '-fsemantic-interposition'
