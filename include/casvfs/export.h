#ifndef CASVFS_EXPORT_H
#define CASVFS_EXPORT_H

#if defined(_WIN32) || defined(__CYGWIN__)
  #if defined(CASVFS_STATIC)
    #define CASVFS_API
  #elif defined(CASVFS_EXPORTS)
    #define CASVFS_API __declspec(dllexport)
  #else
    #define CASVFS_API __declspec(dllimport)
  #endif
  #define CASVFS_CALL __cdecl
#else
  #if defined(__GNUC__) && __GNUC__ >= 4
    #define CASVFS_API __attribute__((visibility("default")))
  #else
    #define CASVFS_API
  #endif
  #define CASVFS_CALL
#endif

#endif /* CASVFS_EXPORT_H */
