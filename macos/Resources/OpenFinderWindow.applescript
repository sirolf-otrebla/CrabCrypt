on run arguments
    set volumeFolder to (POSIX file (item 1 of arguments)) as alias
    tell application id "com.apple.finder"
        set volumeWindow to make new Finder window to volumeFolder
        set toolbar visible of volumeWindow to true
        if sidebar width of volumeWindow is 0 then set sidebar width of volumeWindow to 180
        activate
    end tell
end run
