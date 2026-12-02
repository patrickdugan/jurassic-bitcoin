# Loaded only for the BitcoinCore project. Define the driver after its libraries.
function(jb_add_replay_target)
  add_executable(jb_fixture_replay "${JB_DRIVER_DIR}/core_replay.cpp")
  target_include_directories(jb_fixture_replay PRIVATE "${PROJECT_SOURCE_DIR}/src" "${PROJECT_BINARY_DIR}/src")
  set_target_properties(jb_fixture_replay PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/bin")
  target_link_libraries(jb_fixture_replay PRIVATE core_interface bitcoin_consensus bitcoin_util)
endfunction()
cmake_language(DEFER CALL jb_add_replay_target)
