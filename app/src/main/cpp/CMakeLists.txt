cmake_minimum_required(VERSION 3.22.1)
project(zygisk_tool LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)

FetchContent_Declare(
    imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG        v1.91.5
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(imgui)

FetchContent_Declare(
    dobby
    GIT_REPOSITORY https://github.com/jmpews/Dobby.git
    GIT_TAG        master
    GIT_SHALLOW    TRUE
)
set(DOBBY_GENERATE_SHARED OFF CACHE BOOL "" FORCE)
set(DOBBY_BUILD_EXAMPLE OFF CACHE BOOL "" FORCE)
set(DOBBY_BUILD_TEST OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(dobby)

set(IMGUI_SOURCES
    ${imgui_SOURCE_DIR}/imgui.cpp
    ${imgui_SOURCE_DIR}/imgui_draw.cpp
    ${imgui_SOURCE_DIR}/imgui_tables.cpp
    ${imgui_SOURCE_DIR}/imgui_widgets.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_android.cpp
)

add_library(zygisk_tool SHARED
    main.cpp
    stealth/stealth.cpp
    stealth/protection_detector.cpp
    hook/hook_manager.cpp
    il2cpp/il2cpp_api.cpp
    il2cpp/il2cpp_inspector.cpp
    ue4/ue4_inspector.cpp
    imgui_overlay/overlay.cpp
    imgui_overlay/menu_ui.cpp
    ${IMGUI_SOURCES}
)

target_include_directories(zygisk_tool PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/zygisk
    ${imgui_SOURCE_DIR}
    ${imgui_SOURCE_DIR}/backends
)

target_compile_definitions(zygisk_tool PRIVATE
    IMGUI_IMPL_OPENGL_ES3
)

target_link_libraries(zygisk_tool PRIVATE
    dobby
    EGL
    GLESv3
    android
    log
    dl
)

target_link_options(zygisk_tool PRIVATE
    -Wl,--gc-sections
    -Wl,--exclude-libs,ALL
)
