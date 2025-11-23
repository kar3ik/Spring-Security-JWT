package com.example.firstSecurity.controller;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.example.firstSecurity.entity.User;
import com.example.firstSecurity.service.UserService;

/**
 * Simple REST controller:
 * - POST /register : create user (password encoded)
 * - POST /login    : authenticate and return JWT
 *
 * Uses @Autowired field injection for simplicity.
 */

@RestController
@RequestMapping("/api")
public class UserController {
	
	 	@Autowired
	    private UserService userService;

	    // Register a new user (accepts JSON with username & password)
	    @PostMapping("/register")
	    public User register(@RequestBody User user) {
	        return userService.register(user);
	    }

	    // Login: returns JWT string when credentials valid
	    @PostMapping("/login")
	    public String login(@RequestBody User user) {
	        return userService.verify(user);
	    }
	    
	    @GetMapping("/hello")
	    public String hello() {
	        return "Hello Karthik! You accessed a PROTECTED ENDPOINT ✔";
	    }

}
