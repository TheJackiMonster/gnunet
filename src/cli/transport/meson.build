executable(
    'gnunet-transport',
    ['gnunet-transport.c'],
    install_rpath: rpath_option,
    dependencies: [libgnunettransportmonitor_dep, libgnunetutil_dep],
    include_directories: [incdir, configuration_inc],
    install: true,
    install_dir: get_option('bindir'),
)
